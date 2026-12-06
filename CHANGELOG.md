# Changelog for the cryptoluggage project

## v4.0.1 - Under development

### Fixes
- `cl gui`, Keyslots tab: the **Compact** button shows only when at least 10% of the file can be reclaimed (the same
  threshold as the automatic compaction); the space-efficiency bar is always there.
- TPM: a USB or removable drive that boots, or may, and is plugged in is now pointed out before a PCR-bound slot is
  sealed (`key add --tpm-machine|--tpm-os`, `cl create` with those, and the same in `cl gui`) and in the reason when
  such a slot is refused. Such a drive, left in while the computer starts, can change the boot measurements. New:
  `cryptoluggage.boot_media` (no root; `python3 -m cryptoluggage.boot_media` prints what it sees). While such a drive
  is in, the word to type for a PCR-bound enrolment is `BOOTUSB` (in `cl gui` too, which otherwise asks for a click),
  and the words "Bootable drive plugged in" are bold in the accent colour.
- `cl gui`'s tray icon menu has **Lock GUI**: it ends the GUI session, whatever tab it was opened from. Closing a tab does
  not lock (the session lives on the server until it expires), and a new tab is refused while a session exists, so until
  now the only way out was Exit and a restart.
- `cl gui`'s tray icon has a menu (right click): **Open** and **Exit**. Exit stops every `cl gui` of the user, closing
  the luggages they hold, kills one that does not stop in time, and ends this one; the user service then starts a new,
  locked one. `cl` processes other than `cl gui` are left alone.
- `cl gui`'s tray icon follows lock and unlock at once. The helper rebuilt the whole icon for every property the tray
  read (over a second each, many reads per change); each icon is now built once.
- `cl tpm install` no longer prints the System info box (`cl info` shows it). With `--print-only`, standard output of
  `cl tpm install` and `cl tpm uninstall` is the script alone, so a saved script parses and `sha256sum` gives the hash
  that `cl tpm install` announces.
- `cl sign` and `cl verify`, also at the prompt, no longer wait for ever on a FIFO. The file to sign or verify and the
  signature record to verify must be regular files (links are followed); anything else is refused, so a pipe, such as
  a shell's `<(command)`, is no longer accepted. How `sign` writes its record, with or without `--force`, is unchanged.
- `cl gui`: creating a luggage under the name of a SQLite side file (`-journal`, `-wal`, `-shm`) of an open luggage, or
  of the GUI's own, is refused (`open_luggage`), as writing such a file already was.
- Compaction: the directory made for the compacted copy is opened at once and used only if it is empty and this user's,
  so what takes its name at that instant is left alone. A swap that fails because that directory was moved no longer
  closes the Luggage.
- `make dist`: the release image makes its build script executable, whatever mode the checkout has.

### `cl gui`: the GUI's setup has one place
- The GUI's luggage is always `.config/cryptoluggage/webui.lug` in the home directory that the password database gives
  your account, for `cl gui`, the background service, `cl gui setup` and `cl gui reset`. `XDG_CONFIG_HOME`, `HOME` and
  every other environment variable no longer move it. The machine's records about it (the rollback record, the TPM
  keyslot's local secret) are kept in the same directory; other luggages' records follow the same rules as before. An
  older `manager.lug` there is still renamed. An install that ran with `XDG_CONFIG_HOME` unset needs nothing.
- If your GUI was set up somewhere else (`XDG_CONFIG_HOME` pointing there), that set-up is no longer used: `cl gui` asks
  you to set up a new one. The old file is not moved or deleted.
- Gone: the note of the GUI's place (`gui-location.json`; an existing one is left alone), the choice between several
  places, and `--config-home` of `cl gui setup` and `cl gui reset`.

### Manual front page and README

- The front page now shows the left column (what it is, key points) and, on the right, two pictures of the GUI; the
  **Walkthrough** and **Anatomy** buttons switch the right column to the step-by-step walkthrough or to the infogram of a
  luggage, whose parts link to the pages of the manual that explain them (the same for the infogram of the keyslots).
  `#walkthrough` and `#anatomy` in the address open those views directly. New key point: developer and agent ready.
- The README's front is that left column, with links to the published manual.
- `cl gui`: in a narrow window the name in the header of the main view shrinks to fit.

### `cl gui`: secrets as a CSV, QR codes, the root folder

- **Export secrets** and **Import secrets** (under the list of the Secrets tab) do what `cl secret export` and
  `cl secret import` do, in the right column. Export says in red that the file is **not encrypted**, can take all the
  secrets or only the selected one, creates the file for the user only (mode 600) and never replaces a file without asking
  (nor writes through a symbolic link without saying where it leads). Import reads the file first, asks before
  overwriting secrets that exist, and puts in all of it or nothing. New server methods: `secrets.export_csv`,
  `secrets.import_csv` (with `dry_run`), `secrets.qr`.
- **QR code...** (Secrets tab) shows a QR code of one `name: value` line of the shown secret, like `cl secret qr`. It is
  drawn in the page and never written anywhere; it goes away on Hide QR, on selecting another secret and on locking.
- Files tab: the root folder `/ (root)` is a row of its own, selectable and extractable (its contents go straight into
  the folder you choose, after asking). The **Extract...** button reads **Extract file...** or **Extract directory...**.

### `cl gui`: several luggages open at once
- The page can hold several luggages open in one session. The name at the bottom left is now a control with a small
  triangle: it opens, upwards, the list of open luggages (the one on screen marked; a click switches) and the entry "Open
  or create a luggage...", which closes none of them. The front page has the same control while any is open.
- The **Lock luggage** button is gone. Each luggage in that list has a padlock button that locks that one only. After
  locking the one on screen the page shows the one shown before it, or the front page. **Lock GUI** locks everything, as
  do the 5-minute session expiry, Reset GUI, a GUI set-up replaced on disk, a reload of the page and stopping the
  server. When the page's own idle timer runs out inside a luggage it locks every open luggage (it locked the one).
- Switching or locking with unsaved edits asks first, as changing tabs does. Leaving a luggage's view drops what it showed
  and cancels its questions and its key's PIN prompt. What it had already sent finishes in that same luggage; if that
  fails, the page says so when you are back in it.
- Opening a file that is already open, by any path or link to it, shows it, without asking for anything. A second
  **copy** of an open luggage (another file with the same identity) is refused until the open one is locked: closing an
  older copy after a newer one would lower this machine's rollback record without a warning.
- One luggage is opened or created at a time, and one operation with a security key or the TPM runs at a time in the whole
  session (`busy` otherwise), so two luggages cannot both pass the PIN-retry gate on the same count. There is no limit on
  the number of open luggages.
- HTTP API of the page (incompatible, for whoever scripts it): the server has no "current luggage". `luggage.open` and
  `luggage.create` return the luggage's id (`luggage`, with `path` and `already_open`), and every request that acts on a
  luggage must carry it; one without it is `bad_params`, an unknown or closed one `unknown_luggage` (404). New:
  `luggage.list`. For a file that is open, `luggage.info` answers only `name` and `open_luggage`. Events carry `luggage` and the request's
  `tag`; a PIN or passphrase prompt also carries `prompt`, which `luggage.provide` must send back. `session.fresh`
  closes all. `cl serve` (JSON lines on stdin / stdout) is unchanged: one luggage per process.
- No request reads or writes a file that this server holds as a luggage: one that is open (the requester's own
  included), being opened, locked but still finishing, or being compacted, and the GUI's own. This covers importing
  (also from inside an imported folder, and then nothing is imported), extracting, signing, verifying, loading or saving
  a text file and `luggage.info`; the error is `open_luggage` ("that file is an open Luggage; lock it first"). Reading
  such a file dropped the locks of its open database, and extracting or saving with "overwrite" could destroy it. An open
  waits a moment for a request that is reading that file, then says `busy`.
- **Lock GUI** (and whatever else ends the session) also waits for a luggage that was locked on its own just before and
  is still finishing.
- While another luggage is open, a file whose public identity cannot be read is not opened (`busy`): a copy is never
  opened just to be refused, which could move this machine's rollback record.
- `cl gui reset`: a message that cannot be printed (the terminal has gone away) no longer stops the roll-back before the
  old set-up is back.
- Importing into the root folder works: the page's import failed there with "The folder '/' does not exist". In the
  library, `dir_from_path("/")` and `dir_from_path("")` are the root (with `create=True` they made a folder named "").
  A virtual path starting with `//` (what "+ Dir" sends for a name typed with a leading `/` under the root) no longer
  loops for ever, using up memory.
- The unlock page's state (`/api/gate/state`, which needs no token) no longer reads the GUI luggage's raw bytes to hash
  them: that dropped the database locks of the GUI's own open copy. It shows the same as before. The library's
  `Luggage.inspect(path, fingerprint=False)` reads through sqlite only.

### Deleting removes the data; big Luggages stay usable
- Deleting files and folders in a format_version 2 Luggage now removes their rows from the file, in the same
  transaction. Before, only the index entry was dropped: the content could still be decrypted with the master key until
  a later write happened to turn its rows into decoys, nothing was ever freed, and the file only grew. Overwritten and
  deleted secrets were already removed at once. sqlite overwrites what is deleted with zeros (`secure_delete`). Copies of
  the file made earlier (backups, the history of a synced folder), and blocks the filesystem or disk has not reused yet,
  are not affected.
- Only a limited number of decoys is kept, from 8 to 32. While there are fewer than 32, a fresh one takes the place of
  each removed row; beyond that the number of rows drops, which someone comparing copies of the file can see
  (overwriting a long secret could already show that).
- Existing Luggages: what earlier versions left behind is removed by the first change to a secret, file or folder, or
  by `cl luggage compact`. That one change reads the whole Luggage. Opening and reading never write.
- The central index now lists the decoys, so a change reads only what it touches instead of decrypting everything
  stored. A row is still deleted as a decoy only after it has been decrypted and found to be one. The format is the
  same (`format_version` 2): versions that do not know the list ignore it and drop it when they write, and the next
  change by this version works it out again.
- Folder imports, deleting a folder, importing secrets from CSV, `backup`, `check`, extracting a folder, `file info` and
  the GUI file list no longer read or rewrite the central index once per item (in a big Luggage that took minutes to
  hours). A folder import is committed in transactions of up to 1000 files or 64 MiB (so a killed process can lose the
  last of them, where it used to lose the last file); importing a CSV of secrets is now one transaction, all or nothing.
  New library method `Luggage.secrets.set_many(mapping)`.
- Fixed: `backup` added a folder with an empty name to every copy.
- A write that fails or is interrupted by Ctrl+C is now always rolled back whole (if the interrupt arrives once the file
  has the change, it is kept whole, and memory follows); before, a half-made change could stay pending, which the next
  write would have committed. This covers every write: secrets, files, deletes, moves, imports, keyslots, passphrase
  changes, upgrades and the last step of compaction, where it could leave a file that no longer opened or had lost its
  index. A `format_version` 1 passphrase change interrupted while deriving the new key did the same. As a second line
  of defence, no write starts while the database has a change pending (`LuggageUnfinishedWriteError`: close the
  Luggage, which discards it, and open it again), and `close` discards it. Compaction no longer commits whatever it
  finds pending.
- Compaction is atomic: the file is the one from before or the compacted one. An interrupt just after the swap no longer
  leaves the open Luggage on the old, removed file; if reconnecting fails, the Luggage is closed.
- A compaction that was killed leaves a folder with a complete encrypted copy next to the Luggage, which can hold
  content deleted since. Opening or compacting the Luggage now removes it when that can be proven safe (a record in it,
  encrypted with the master key, names this file, that very folder, this host and a generation the file has reached, and
  nothing holds its lock). Otherwise it stays and a warning says why; so do folders from earlier versions and from
  `format_version` 1. Library: `Luggage.compaction_leftovers_removed` and `compaction_leftovers_kept`.
- Fixed: after a failed or interrupted import, move or new folder, folders created for what did not make it into the
  file stayed in memory, and the next write saved them, empty.
- Fixed: moving a folder to a new path below itself (`mv d d/new`) removed the folder, and everything in it, from the
  tree, and saved it that way, with no error. It is refused, as moving it into an existing subfolder already was.
- Fixed: the library's `move` of the root folder (of `encrypted_fs[folder]`, that folder) is refused; it could corrupt
  the tree in memory.
- The manual states practical size limits, from measurements.

### Tests: kept off this machine's security hardware
- A regular test run can no longer reach the installed TPM broker (`/run/cryptoluggage-tpmd.sock`), the FIDO2 device nodes
  (`/dev/hidraw*`) or the TPM (`/dev/tpm*`), in the test process or in the Python processes it starts; the software
  stand-ins work as before (`test/hardware_isolation.py`). Before, a full run tried to connect to a real broker some 200
  times and opened the HID devices. Only the opt-in tests (`CRYPTOLUGGAGE_HW_TESTS=1`, `CRYPTOLUGGAGE_SUDO_TESTS=1` as
  root) lift this, and only while they run.

### Changed: key changes ask for no re-authentication
- The rule is now the same for every key change: **an open luggage allows key changes without re-authentication**.
  Changing the passphrase no longer asks to prove anything again: `cl key pass` from a session opened by a TPM, security
  key or passkey no longer asks for the current passphrase (or another touch of the key), and the web interface's "Change
  passphrase" no longer asks for the current passphrase. `cl serve`'s `keys.change_passphrase` no longer takes `old`; a
  `slot_id` given must name the slot the change would touch. Removing and adding keys already asked for nothing again.
  What a change itself needs is still asked: the new passphrase twice, the typed word for a removal that cannot be
  undone, and the touch (and PIN) of a security key being enrolled. The library's methods are unchanged.

### Security review fixes
- Opening a format_version 2 Luggage now checks that its `luggage_id` is the public identity key derived from the master
  key, and refuses the file otherwise (`LuggageIntegrityError`), also when the ID is missing or of another shape (such as
  32 hex characters). The ID is in the unencrypted parameters row and a TPM keyslot bound to PCRs alone does not depend
  on it, so an older copy of such a file with another ID opened without the rollback warning. A refused file is left byte
  for byte as it was and no local rollback record is written. `cl open`, `cl info --check` and `cl gui` say what is
  wrong. Files made by `create`, hardware-only creation, upgrades, passphrase changes, keyslot changes, backups and
  compaction all pass the check.
- Upgrading a format_version 1 Luggage that holds secrets which are not text (an int, a list, bytes, ... or a name that is
  not a string; only the 3.x library could store them) is now refused before anything is written, naming the secrets. It used
  to "succeed" and leave a file that no longer opened (a non-string name was silently turned into text). New test: luggages
  written by the published 3.x releases upgrade intact. `cl open --legacy` now refuses a pre-3.1.0 file before writing to it
  too: it no longer rewrites the pickled parameters as JSON ahead of the upgrade, which replaces them in its own
  transaction, so an upgrade that is refused or fails leaves the file as it was. (`Luggage(path, ..., legacy=True)` in the
  library rewrites them on opening, as before.)
- `cl open --legacy`: a tampered pre-3.1.0 file could change settings of the library while its pickled parameters were
  being read, before any passphrase was checked (for example the Argon2id cost of the upgraded file's new keyslot, down to
  the minimum, without a word). That blob now only ever sees an empty stand-in class, from which two type-checked values
  are taken; and neither it nor the pickled secrets and file tree of format_version 1 can change a class any more.
- One wrong security-key PIN now costs the key exactly one retry, in `cl` and in `cl gui`. It was offered again for further
  keyslots and by further kinds of slot (two keys enrolled with a PIN lost two retries per typo, passkeys added more), and a
  key blocks after three wrong PINs in a row, for good after eight. A failed or cancelled request to the key is also no
  longer repeated for every keyslot. Library: `Fido2Interaction.pin_rejected` records a rejection for all factors sharing
  the object during one operation: an open, an enrolment, or a `find_keyslot_for_factor` look-up (give the factor for the
  other FIDO2 mode `after=` the first one, so that it belongs to the same look-up). The next operation may offer a PIN
  again, also on a reused interaction object; one that cannot take the attribute no longer causes an `AttributeError`.
  The factors of one operation do not rely on that attribute: they share a `PinAttempts` object (`Fido2Factor`'s new
  `pin_attempts=`; `after=` hands it on), so a wrong PIN costs one retry also with an interaction that cannot hold it.
- `cl gui` (and `cl serve`): checking a new hardware-only Luggage uses the security key that was enrolled, instead of
  looking for connected keys again (a second key plugged in meanwhile made the creation fail and delete the new file).
- `cl gui` (and `cl serve`): signing and verifying no longer hang on a FIFO. The file to sign or verify and the signature
  file must be regular files (links to one are followed when reading).
- Plaintext is only ever written over a regular file: extracting (`cl extract` and the GUI, a file or a folder) and the
  GUI's text file writing refuse a FIFO, a device or anything else, with `NotRegularFileError`. With overwrite they used
  to hang on a FIFO, or hand the plaintext to whatever was reading it; extracting one file onto a FIFO crashed
  (`RuntimeError`). When a folder extraction is refused part-way, what was already extracted stays.
- `cl gui` (and `cl serve`) now has the CLI's PIN-retry gate: with two or fewer PIN attempts left, or a key that wants to be
  replugged, no PIN is sent to it (unlocking, set-up, adding and identifying keys); the error `pin_retries_low` says why.
  Touch-only slots still work. The page has no "try anyway"; `cl open --fido2` remains the explicit way.
- `cl gui`: the unlock throttle could be bypassed. A wrong passphrase or passkey sent with `"method": "tpm"` was not
  counted, and a request naming no way of unlocking could end in a passphrase prompt that took one guess after another
  outside the throttle. What is sent now decides what is tried and counted; a `method` that does not match it, and a
  request that names no way, are refused (`bad_params`; `{}` used to answer `passkey_required` or prompt).
- `cl gui` now listens on `[::1]:10099` as well as `127.0.0.1:10099`, and does not start if the IPv6 one is taken. The
  browser is sent to `localhost`, which may mean `::1`: another local program listening there was shown to the user under
  the page's own origin. (While `cl gui` is not running the port is still anyone's.)
- `cl gui`: a session no longer expires under its own running request (a long import, an open file chooser); the idle time
  starts again when it ends. Expiring no longer holds up every other request while it waits for a busy worker, and a
  request that arrived just as the session was locked is answered (401) instead of waiting for ever.
- `cl gui`: what clients can hold is bounded. A request has 30 s in all to arrive (it was 30 s per read, so a trickle held
  a thread for ever), at most 64 connections are served at a time (503 beyond that), and at most 16 unauthenticated event
  polls wait at once.
- `cl gui`, smaller fixes: a damaged list of recent luggages no longer makes the page answer 500 for good (what makes no
  sense is left out); control characters sent by a client no longer reach the log; the Content-Security-Policy allows no
  frames at all and names the PDF worker's source; reading a text file refuses FIFOs and other non-regular files instead of
  hanging; the file chooser's parameters are type-checked; searching for luggages works with `/` as the root; the GUI
  luggage is not created in a configuration directory that belongs to another user.
- A failed `cl create --fido2-*/--tpm-*` (or its GUI equivalent) no longer deletes an existing `<path>.bak`, which
  version 4.0.0 and earlier wrote as your backup.
- Luggages with `#`, `?` or `%` in their path: the looks at a file that need no passphrase now open the right file, read
  only. For such a name `cl open` did not try the TPM keyslot, and stray empty files were created next to it.
- TPM broker installer: the generated root scripts and the sudo bootstrap set `PATH` to the system directories first, and
  a reinstall now replaces a running broker (`enable --now` left the old daemon and units in place). The install script
  stops socket and service before it changes any of their files, goes on only if neither is still active, and starts the
  socket once the new files are in place. If a step fails after the stop, it says that the installation failed, starts the
  socket again if it was running before, and says whether it is running now. Not yet run on a real system.
- `cl tpm info` says when the installed broker differs from the one in this version of cryptoluggage (`run cl tpm install
  again`): the install records a hash of its code. Every broker installed before this version is reported as different.
- Manual: the TPM page now warns that, without TPM parameter encryption (not implemented), a **discrete** TPM receives and
  returns the master key unencrypted on a bus that somebody with physical access can tap. A firmware TPM has no such bus.

### `cl gui`: setting up and resetting (findings F1 and F6 of the review)
- Anyone who reached the port could reset the GUI's own luggage without credentials, set it up again and get a session.
  `/api/gate/reset` is now accepted only with the current session token (401 otherwise, and nothing changes).
- **The GUI is set up in a terminal only.** The web server can no longer create or replace its luggage:
  `/api/gate/first_run`, `/api/gate/strength` and the first-run screen are gone. New `cl gui setup` (password, security
  key, TPM or no passphrase; never overwrites; leaves nothing behind when it fails or is interrupted, also by a Ctrl+C
  just as the finished file gets its name). A plain `cl gui`
  asks the same questions before it opens the port; without a terminal it exits with status 78. A browser passkey cannot
  be chosen there; existing passkey GUI luggages unlock as before.
- New `cl gui reset` removes the GUI's luggage and sets up a new one. It works from any directory and any terminal of
  your user, also one whose `XDG_CONFIG_HOME`, `HOME` or virtual environment differ from the server's: no path or
  variable to give (see "the GUI's setup has one place" above). Before anything is removed it shows the exact path and
  asks for the word `RESET`, in a terminal only. It removes only a regular file of yours at the GUI's place (never a
  symbolic link) that reads as a luggage. The old set-up goes only once the new one is ready: cancel or fail at any
  point before that and it is where it was.
- On the locked page "Reset GUI" shows `cl gui reset` for you to type, and the not-set-up page shows `cl gui setup`.
  Nothing from the page goes to the clipboard: whatever else got hold of the port could otherwise put a command of its
  own there. Where plain `cl` is likely not found (a virtual environment, a source tree), the full program is shown too,
  as text. The public gate state no longer carries commands or the GUI's paths. A running server uses the new set-up
  without a restart, and drops the session, the throttle and what it remembered of the old one.
- The warning for a GUI that opens without typing (no passphrase, TPM) now says what that gives away: anyone who can
  reach the port, other accounts and sandboxed apps with network access included, can read and overwrite your files as
  you and open luggages that need no typing. The behaviour is unchanged.
- A further SIGTERM or SIGHUP no longer cuts short the roll-back of an interrupted set-up or reset. `cl gui setup` and
  `cl gui reset`, and a reset that fails, say where an old set-up that a reset set aside is still there (after a killed
  reset, say); it is never moved or deleted for you.

### `cl tray install` / `cl tray uninstall`
- `cl gui` with its tray icon as a systemd user service, from any installation (replaces `systemd/install.sh`, which only
  worked from a source tree). Installing sets up the GUI first or checks that its setup opens, and undoes what it did if
  anything fails. `--print-only` on both. Refused as root. Not yet run against a real systemd user session.
- The service runs with the new `cl gui --no-idle-exit`: the server (and the icon) no longer goes away after 30 idle
  minutes; sessions still expire after 5. A tray helper that stops is started again.

### New Luggage files never replace anything
- A forced `clone` whose replacement failed, and which then could not put one of the destination's `-journal`, `-wal` or
  `-shm` files back, **deleted the ones it had moved** with its temporary directory. Each is now put back by itself;
  what cannot go back stays where it was moved to, and the error (`SideFilesNotRestoredError`) says where that is.
- An interruption just after a new luggage file got its name could leave it behind: in the creation's last step
  (library), and in `cl create --fido2-*/--tpm-*` (which then said "No file was created." about a file it had made) and
  the same flows of `cl gui`/`cl serve`.
- `cl serve` and the web interface: a failed hardware-only or passkey-only creation **deleted whatever was at the path**,
  also when it failed because a file was already there (one that appeared after the first check, or a dangling link).
  The clean-up (the CLI's too) now removes only the file the failed creation made.
- `create_new` (every way of creating a Luggage) builds the file in a private directory and gives it its name in one
  step that cannot replace anything. Before, a file swapped for a link while it was being created was written through,
  and a `-journal` file or link already at the path was deleted by sqlite. New: a leftover `<path>-journal`, `-wal` or
  `-shm` is refused; a creation that fails leaves no file, also one interrupted with Ctrl+C right after the file got
  its name. The clean-up removes only a regular file that is still the same one (held open until then, so no other file
  can have its identity) and still holds what was made.
- `backup` and `luggage backup` (`clone_to`) without force: a dangling link at the destination was replaced (`backup`
  also deleted whatever appeared between its check and its write).
- With force, `backup()` destroys what it did before: it removes the file at the destination, then writes the copy
  there (a copy that fails leaves no good file). `luggage backup --force` (`clone_to`) still replaces the destination
  only once the copy is complete.
- `luggage backup --force` onto a destination with a leftover `-journal` or `-wal` reported success and left a file that
  did not open (also in earlier versions): the destination's `-journal`, `-wal` and `-shm` now go with the file that is
  replaced.
- Compaction no longer replaces a symbolic link with a regular file (a Luggage opened through a link was left stale at
  the link's destination); it also no longer replaces a file that was put at the path while the Luggage was open.
- `secret export` and `sign` without force create their output exclusively: they truncated a file that appeared after
  their check, and wrote through a dangling link.
- The web page no longer extracts a file with overwrite before asking: it relied on the system's "save as" dialog, also
  for the destination of a link chosen there.
- Renaming an old `manager.lug` to `webui.lug` can no longer replace anything.
- `container/legacy-migrate/migrate-legacy.sh` no longer overwrites an existing `<luggage>.bak` (or writes through a
  link there): it stops.

### Fixed: message of a forced compaction
- `cl compact` that finds nothing to gain no longer advises forcing it ("pass 'true' ... or drop --lazy") when it already was
  forced: it says the file cannot be made smaller. (A test still expected "Compacted" there since compaction stopped making
  files bigger.)

### Changed: main screen
- The bare `cl` screen (and `cl help`) lists `gui` in its own "Interface" block under the commands, aligned with them.

### Added: tray icon and user service for `cl gui`
- `cl gui` shows a tray icon (a rounded, solid padlock with a keyhole, drawn at 16 to 256 px; its shackle opens with the GUI): green while the GUI is closed (locked), orange while it is open
  (unlocked); a click opens a new tab on `http://localhost:10099/`. It is a small helper process (`cryptoluggage/trayicon/`,
  run with `/usr/bin/python3`, needs python3-gi) started and fed by `cl gui`; no helper or no tray means no icon, nothing else
  changes. `--no-tray` / `CRYPTOLUGGAGE_NO_TRAY` turn it off.

### Changed: secrets view, keyslots view, compaction
- `cl gui`: a luggage opens on its information (the Keyslots tab); the luggage name is over the padlock, in the accent orange and 25% bigger.
- `cl gui` (Keyslots): the Format row reads "2 (see security model)", the last words linking (new tab) to the security model page of the project site.
- `cl gui` (Files): "+ Dir" also uses the right column: a dropdown picks the parent folder (the root included) and an input
  gives the name (a/b creates both); an existing name is refused. Importing several files and folders is now all or
  nothing: the whole import is refused up front if anything would overwrite a name (or is missing, or two sources share a
  name), and if it still fails half-way what it added is deleted again (the undo is node by node, not one database
  transaction). New server method `files.import_many`.
- `cl gui` (Files): "Files" opens the system dialog (kdialog, zenity or tkinter, on the machine running the server) with
  multiple selection, and "Dir" the system folder chooser. What was chosen is listed in the right column (a folder's contents
  fill the list; the list scrolls when long), with the number of files and the total size, and a dropdown picks the
  destination folder in the luggage (the selected folder, or the folder of the selected file, to begin with; clicking in the
  tree changes it). Then Import or Cancel. Without a system chooser the typed path is used as before.
- `cl gui`: a favicon, a bright orange blocky padlock.
- `cl gui`: the maximize button now really widens and heightens the main box (it came out narrower than the normal size on wide windows).
- `cl gui` (Secrets): while a secret is shown read-only, "name:" in every "name: value" line is accented and clickable;
  a click copies the value to the clipboard (cleared after the same delay as Copy user / Copy pass). The tree-view icon
  looks like a tree. "+ New folder" is now "+ Folder" (creates an empty folder). The Files tab buttons are "↓ Files", "↓ Dir" (import from disk, with a download icon) and "+ Dir" (new empty folder), without ellipses.
- `cl gui` (Keyslots): the Rollback row is coloured like the CLI (green "valid", red "invalid", amber "not present"); the
  System table is coloured with the CLI's codes; the keyslot details no longer show "Difficulty" (it stays in the strength
  bars and in `cl key list`) nor "Opened this session"; the Back button floats to the bottom of the right column. The
  "Compacted" message is green.
- PDFs in the Files tab are always drawn by the bundled pdf.js (Firefox set to "Save File" still offered a download
  because `navigator.pdfViewerEnabled` does not reflect that setting).
- Compaction never makes the file bigger: VACUUM is not idempotent and could rebuild an already compact file a page or two
  larger ("12.5 MiB -> 12.5 MiB (-8192 B reclaimed)"); the original is now kept in that case and reported as nothing to
  reclaim.

### Changed: PDF preview without the browser's viewer
- `cl gui` (Files): when the browser's own PDF viewer is off (Firefox set to save PDFs, for example) the PDF is drawn page by
  page on a canvas with the bundled pdf.js 4.10.38 (Apache-2.0, served from the local server, nothing fetched from the
  internet), from memory: nothing is written to disk. With the viewer on, the browser's viewer is still used.

### Changed: luggage information
- `cl gui` (Keyslots tab, luggage information): a "Space efficiency" row under the file size shows how much of the file is in
  use as a bar (full = nothing to reclaim) with the Compact button in the same row; compacting brings the bar back to full.
  The separate Compact button is gone.
- The Keyslots tab has a "Keyslots" title over its list. The luggage information no longer shows the Keyslots summary or
  "Unlocked with", and shows the KDF only when it is not the default (argon2id, 2 GiB, 1 pass, 4 lanes): fixed parameters
  belong in the manual, not in the information. The system information (host, versions, FIDO2 and TPM support) is a "System"
  table under it. Unselected tabs have a lighter border, and the Sign and Verify buttons are centred in their column.
- The format version is shown as just the number ("2") in the CLI (`cl info`) and in the GUI, without the release note.

### Changed: the open-luggage view, round 2 (`cl gui`)
- The columns start at 1/3 - 2/3. The tabs (Secrets, Files, Signatures, Keyslots) are four equal-width buttons across the
  main box under the logo, with a dim neutral border. The right column is top aligned and the box for the secret (or the
  file preview) keeps the rest of the column whether it holds anything or not, so the view does not change size.
- A square button next to the search box cycles the list mode. Secrets: the tree or plain full names (`node/test`, no
  nesting). Files: the tree or an icon view (folder, PDF, image and plain file icons, no thumbnails): a click on a folder
  goes into it, Up goes back, a click on a file selects it as in the tree.
- A maximize / restore button at the top right corner of the main box makes it fill the window (14 px margin all round).
- Kept in the web UI luggage with the lock timer's on/off (`idle_pause`), checked by the server and restored on every
  unlock: the divider position (`column_split`, between 1/3 and 2/3), `secrets_view`, `files_view` and `maximized`.
- Signatures: the Sign / Verify action buttons in the right column span the column like the other block buttons.

### Added: passkey keyslots (WebAuthn PRF, in the browser)
- A new keyslot type, `passkey`: a WebAuthn credential used through `cl gui`, with whatever authenticator the browser
  offers (a security key, this device's platform authenticator, a synced passkey). Its secret is the WebAuthn `prf`
  extension's output for a per-slot salt; the page sends it to the local server, which derives the key-encryption key with
  HKDF. The Keys tab has "passkey (this browser)" in Add key; Unlock has "Use passkey" for any luggage with one; the manager
  luggage (the page's own lock) can be opened with one too (`/api/gate/unlock` and `first_run` take a `passkey`).
  An authenticator without PRF support is refused at enrolment and nothing is enrolled; whether user verification (PIN or
  biometric) was needed is recorded and asked for again at unlock.
- `cl gui` now opens `http://localhost:10099/` instead of `http://127.0.0.1:10099/` (a passkey's relying party must be a
  domain, so the page has to be `localhost`). The server still binds 127.0.0.1 and accepts exactly those two Host values.
- CLI: `cl key add --passkey` enrols a passkey on a roaming FIDO2 security key (a credential for relying party `localhost`,
  separate from the `--fido2-*` one), and `cl open` and the other openers unlock such slots with the same key. A platform
  or synced passkey cannot be used from the command line (it never leaves the browser or the account): `cl open` says the
  key is not there, and `cl key list` shows the slot as `passkey`. See the manual, "Keyslots".
- Older cryptoluggage versions read these luggages: a passkey slot is an unknown slot type that simply opens nothing for
  them, and the other keyslots keep working.

### Changed: passkey enrolment and unlock in the web interface
- A passkey is enrolled in the browser first, in both "Create luggage" and "Add keyslot". If the authenticator verified you
  (a PIN or fingerprint), nothing else is asked: no warning, no typed word. Only a touch-only passkey, which opens for anyone
  who can use it, still shows the warning and asks for the typed word. The server asks for it only then (`confirmation_required`
  after the page has enrolled). The "verified" flag comes from the page and cannot be proved by the server (the assertion is
  made in the browser), like every confirmation of this API it protects against a mistake, not against a script.
- While enrolling, the status row counts the browser prompts ("Step 1 of 3: create the passkey", ...; 2 steps when the
  authenticator gives the secret at creation). Each step may ask for the PIN and a touch.
- The description of the Passkey method says that a PIN or fingerprint it asks for is needed each time, and keeps the
  extra-copy-in-memory note.
- Unlocking a luggage (or the GUI) that has only a passkey starts the browser's passkey prompt by itself; the "Use passkey"
  button stays for a retry. Passphrase, FIDO2 and TPM behave as before.

### Changed: web interface (security review)
- Loading the page (`GET /`) no longer closes the open luggage: that request is public, so any web page could send it. The
  page that was reloaded (F5) tells the server with its session token (`session.fresh`), which closes the luggage and
  keeps the GUI session. Nobody who merely reaches the port can close it; a new GUI session never inherits a luggage.
- Plaintext written at a path you give (save text, extract a file, write a signature, export the identity) never goes
  through a symbolic link: files are opened with `O_NOFOLLOW`/`O_EXCL`. A link at the path writes nothing and the reply
  (`symlink`) carries the real path; the page asks "X is a link to Y. Write to Y instead?" and writes there (again
  without following a link). The command line names the real path to use. Links in parent folders are followed as usual.
- Passkey secrets no longer travel as base64 text inside the JSON of a request: the page sends them as raw bytes after the
  JSON part (`application/vnd.cryptoluggage.framed`), the server reads them straight into bytearrays and zeroes them when
  the request ends, and the page zeroes its own buffers. This narrows where a secret can linger; it does not remove
  it (the kernel's socket buffers, the HTTP server's read buffer and the browser may keep copies). `cl serve` (JSON text
  only) still takes base64.
- Passkey is its own group, "Remote", in the unlock set-up, create and add-keyslot views, and its description (and the
  typed-confirmation warning) says plainly that the secret makes an extra copy through the browser and this local server.
- Creating a luggage no longer drops you into it: it is closed and you are back at the front page with the new file
  selected, to open it with the method you chose before anything is stored in it ("Created ... nothing is stored yet").
  A luggage that opens by itself (no passphrase) still opens straight away.
- An empty passphrase is accepted only through a checkbox, "Accept empty passphrase", unchecked by default: when creating a
  luggage or setting up the GUI, adding a passphrase keyslot and changing a passphrase, an empty field keeps the button
  disabled until the box is ticked; typing a passphrase makes the box irrelevant. The existing warnings are unchanged.

### Fixed: passkey and PIN keyslots on the command line (security review)
- With several FIDO2 keys connected, `cl open` of a passkey slot no longer silently asks the first key (and offers it
  the PIN): it refuses and says to unplug the others or pass `--fido2-device`.
- A passkey slot now gets the same user-verification post-check a FIDO2 slot has: an edited public `uv` hint can no longer
  turn a PIN-enrolled slot into a touch-only one (the encrypted label records what was true at enrolment).
- Enrolling a PIN-protected passkey (`key add --passkey`) or a `--fido2-pin` slot now asks for one extra touch-only
  assertion and compares: keys that return the same secret with and without the PIN (some CTAP 2.0 era keys) are refused
  as PIN slots, since the PIN would protect nothing. For a passkey, `key add --passkey --touch-only` enrols it without the
  PIN; for FIDO2 use `--fido2-nopin`. The browser enrolment path cannot make this check on the server.

### Removed: `passgen` and the `util` group
- `passgen` (`cl passgen`, `cl util passgen`, and the prompt command) is gone: `secret set` generates a password when the
  password answer is left blank. The `util` group is gone with it: `help` and `quit` stay as plain commands, and
  `info` is in the `luggage` group (`cl info` with no path is still the System info box).

### Changed: `sign` and `verify` are top-level commands; `export-identity` is removed
- `cl sign <luggage> <file>` and `cl verify <file> <signature> (--luggage-path | --public-key | --public-key-file)`
  replace the `sign` group (`sign` now takes the signature file to write, `--force` to overwrite; it no longer prints
  the record) (`cl sign verify` is now `cl verify`). Both are listed under "Secrets and files".
  `cl sign export-identity` (and the prompt's) is gone: `cl info <luggage> --identity > identity.pub` prints just the
  identity public key (no passphrase), and `cl verify --luggage-path` needs no passphrase either.

### Changed: several FIDO2 keys connected at once
- Opening with touch only (`cl open`, the GUI) no longer refuses when more than one FIDO2 key is connected: each key waits
  for a touch in its own thread, the first touched key opens the luggage and the waits on the others are cancelled
  (`Fido2Factor(race=True)`; `Fido2Factor.device()` then returns the list of keys to hand over). A key without a
  cryptoluggage credential answers with no touch. A PIN is never offered in a race, so a PIN-protected open and enrolling a
  key still refuse with several keys connected (`--fido2-device N` picks one).
- The GUI's Keyslots tab no longer has an "Identify FIDO2 key" button (`cl key list --identify` remains).

### Changed: web interface main view (open luggage)
- The open luggage is shown in the framed block, twice as wide, in two columns with a draggable divider (each column keeps
  between 1/3 and 2/3 of the width). The left column has four tabs (Secrets, Files, Signatures, Keyslots), a search bar and
  a tree (keyslots are a tree by type), with only the "create" buttons at the bottom. The right column shows the selected
  element's name and description, then full-width buttons grouped as reading (Show, Copy user, Copy pass, Display,
  Extract) and writing (Edit, Rename, Delete); the content appears only on request.
- Questions, confirmations, errors and results of actions appear in the right column, not in pop-ups. Extract uses the
  system's "save as" / folder dialog. Signatures: sign and verify with a signature file (`<file>.cls` by default) and the
  system file dialog (`sign.sign` takes `signature_path`, `sign.verify` too; `disk.choose_file` takes `any`, `save_name`
  and `title`).
- One-line logo with the version at its right; at the bottom the luggage name (its path as tooltip), Lock and a bar that
  runs down to the automatic lock, with a pause checkbox kept as a general setting in the web UI luggage
  (`settings.get` / `settings.set`). The same bar and checkbox are next to "Lock GUI" before a luggage is open (which had
  no idle lock in the browser until now).
- Reloading the page (F5) closes the open luggage on the server, so it can be opened again.
- Keyslots tab: add (Interactive / Automatic ways, as in the set-up), change passphrase (an empty one is allowed after a
  warning: `allow_empty`), remove, identify a FIDO2 key, "Compact" (`luggage.compact`), and the luggage information
  with the open padlock when nothing is selected. Name and value lines are two-column tables.
- A new luggage's name is taken as typed: no `.lug` is added; a faint hint offers to add it.

### Changed: web interface set-up and unlock screens
- The framed logo (with the version) is the page's main control. Before the first use it has one button, "Set up GUI on
  this machine"; the set-up screen groups the ways to unlock into Interactive (passphrase, FIDO2 key with touch or touch +
  PIN) and Automatic (TPM machine / OS, "No passphrase"), shows only the inputs of the chosen way, and asks PINs and
  confirmations inside the frame (no pop-ups, nothing to type for the TPM). An empty passphrase is accepted (it is the
  "No passphrase" set-up) and the strength meter is shown from the start.
- The unlock screen tries the automatic ways first (the TPM keyslot, an empty passphrase) with a spinner, then offers one
  button per way the GUI has, goes straight to the controls when there is only one, and has a "Reset GUI" button that
  deletes the GUI's setup after a confirmation (new `/api/gate/auto` and `/api/gate/reset`). A FIDO2 key shows "Don't
  touch the key yet" / "Touch the key now". The page no longer replays old events after a reload.
- Buttons share one style; the Browse button, the secrets tree, the file panel with image and PDF display and a restart
  without waiting for the port are described in the entries above.

### Changed: the web interface's luggage is `webui.lug`
- `~/.config/cryptoluggage/manager.lug` is now `webui.lug`; an existing `manager.lug` is renamed on the next `cl gui`
  (never over an existing `webui.lug`). Tests no longer write into the real `~/.config/cryptoluggage` (`test/isolated_env.py`).

### Added: Tab completion, several arguments and wildcards at the prompt
- Tab completes commands, groups, subcommands, secret names, stored paths and disk paths. `cat`, `icat`, `scat` and
  `qr` accept several names and bash-like wildcards; `ecp` and `icp` accept several sources and a folder last
  (`ecp /a /b dst/`, `icp ~/pics/*.jpg /photos/`).

### Removed: `luggage upgrade`; old formats are upgraded by `cl open --legacy`
- `cl luggage upgrade` (`upgrade-format`) is gone, and `key pass` no longer upgrades the format. A format_version 1 or
  pre-3.1.0 luggage is refused by every command except `cl open --legacy <luggage>`, which asks for a typed `UPGRADE`
  (cryptoluggage creates no backup; the change cannot be reversed) and upgrades the file atomically while opening it.

### Changed: help and error screens
- The top-level help is split into "Luggages", "Secrets and files" and "System"; command cards show the summary as a
  plain line, colour the first three mandatory arguments and dim the options, and no longer have an `Example` row
  (the examples are in the manual, "Command examples"). `luggage_path` is shown as `luggage`.
- Usage errors print the syntax card first, then one `Error:` line, with no logo or System info box.
- `cl info --fido2` lists the connected FIDO2 keys with the index `--fido2-device` takes (`--json` for machines).
- `cl create` accepts `--pass` (the default). `cl info --check` unlocks through the usual TPM, FIDO2, passphrase order
  (read-only: the rollback record is never updated).

### Changed: `cl help -v` is compact
- The expanded overview lists each subcommand with its mandatory arguments only; options are left to the command's own
  card (`cl <group> <subcommand> -h`), so the left column is much narrower.

### Changed: a missing tpm2-tools package is named
- When the tpm2-tools programs are not installed, the daemon now says so (`hello` gains an additive `detail` and
  `tools_missing`; unseal/seal answer `tpm_unavailable` with the detail), instead of "the TPM itself did not respond:
  (no detail)". The reason `tpm2-tools not installed: sudo apt install tpm2-tools` shows in the TPM unlock error
  (`TPM: ...`), in `cl key add --tpm-*` / `cl create --tpm-*`, and in `cl tpm info` (which now says the tpm2-tools
  version is "not installed" and why the TPM is unreachable). See the next entry for the install step.

### Changed: `cl tpm install` installs tpm2-tools when it is missing
- If any tpm2-tools program the service runs is missing from `/usr/bin`, the install script gets one extra first
  step that installs the package (`apt-get install -y tpm2-tools` on Debian/Ubuntu/Raspbian; `dnf`/`yum`, `zypper`,
  `pacman`, `apk` for the other families, picked from `os-release` ID / ID_LIKE and the package manager found on
  PATH). The step is part of the script whose line count and SHA-256 are shown and which `--print-only` prints; the
  interactive flow only names the command. With an unknown distribution or no package manager it installs nothing,
  tells you to install the `tpm2-tools` package yourself, and stops. **Tested only on Debian/Ubuntu (apt)**; the other
  package managers are best-effort and untested.

### Fixed: the TPM daemon unit uses `PrivateTmp=yes`
- The generated `cryptoluggage-tpmd.service` had `PrivateTmp=disconnected`, which needs systemd 256; systemd 255 (Ubuntu
  24.04) logged "Failed to parse boolean value" on every daemon-reload and dropped the setting. It is now `PrivateTmp=yes`
  (the daemon's scratch directory is its `RuntimeDirectory` either way). Re-run `cl tpm install` to refresh an installed unit.

### Changed: a failed TPM unlock says why
- When a TPM keyslot does not open the Luggage, the error names the reason in one short line: `TPM: policy check failed
  (the boot state changed)`, `TPM: cryptoluggage-tpmd is not reachable`, `TPM: no access to /dev/tpmrm0`, no local key
  on this machine, daemon busy / rate limited / timed out, a missing tpm2 tool. `cl open` shows it on the TPM attempt
  line and again if the passphrase then fails too (`Cannot open x.lug. Is the password OK? (TPM: ...)`).
- Python API: `BadPasswordOrCorruptedException.tpm_failure_reason` (None if no TPM factor failed); the exception text ends
  with `(TPM: <reason>)`. Never contains secrets.

### Changed: no `.bak` copy is written any more
- `cl key pass`, `cl luggage upgrade` (and the shell `key pass` / `upgrade-format`, and the web interface's change
  passphrase) no longer write `<file>.bak` first, so no duplicate of the crypto material is left lying around. These
  operations are single database transactions (all or nothing; a crash leaves the file as it was), and compacting
  uses a temp file plus atomic replace. For a deliberate snapshot use `cl luggage backup`. The `cl serve`
  `keys.change_passphrase` reply no longer has a `backup` field.

### Changed: `cl tpm install` no longer prints the script
- The confirmation shows the script's line count and SHA-256 instead of its ~1,300 lines. `cl tpm install --print-only`
  prints the same script (it is now identical on every run), so `cl tpm install --print-only | sha256sum` matches the hash.

### Added: `cl info --keyslots` and `cryptoluggage.keyslot_kinds(path)`
- No passphrase: the keyslot kinds (`passphrase`, `fido2`, `tpm2`) in file order as JSON, each with `needs_pin` (the file's
  own FIDO2 hint; `null` if absent) and `unlockable_here` (a TPM route exists / exactly one security key is connected; no
  touch), plus `counts`. Meant for programs that choose which unlock to try first.

### Added: `cl gui`, a web interface
- `cl gui [<luggage_path>]` starts a local web server (Python standard library only) on `127.0.0.1:10099` and opens the
  browser. Four tabs as in the shell: Secrets, Files, Keys, Utilities, plus a front page with the recent luggages (pinned
  first) and the `*.lug` files found under the working directory. If the port is busy it says so and exits.
- The page is gated by a **web UI luggage** (`~/.config/cryptoluggage/webui.lug`, `0600` in a `0700` directory, only
  the recents list inside), protected by a password, a security key or the TPM. Unlock attempts are throttled; one session
  token (header only), 5 minutes idle expiry, Lock closes everything.
- Requests are accepted only with an exact `Host` and `Origin`; strict CSP, no CORS, no cookies, no directory listing,
  bounded bodies; params and bodies are never logged.
- `cl serve` (hidden) is the JSON-lines method layer the web server reuses. The independent security review of the web
  server is still pending.

### Changed: secrets are plain text again
- A secret is a name and a string, usually `key: value` lines. The structured model (identities, typed fields,
  attachments) and its menus are gone, together with `secret attach`, `secret extract`, `secret detach`, the
  attachment API and the richer CSV shape (the CSV is name and text again).
- `cl secret set` is a text editor again; `Ctrl+G` lists a few kinds of generated password and inserts the chosen one
  at the cursor. The `safe` kind now uses all of `-_.~@+=%#&?/`, which a double click keeps in one word in kitty and
  GNOME Terminal. `Ctrl+S` is the only way to save; `Tab` after `user:` completes from the other secrets' `user:` values.
- `cl secret cat` shows the text in an orange border titled with the secret name (terminal only; piped output is
  the bare text), with the `field:` names right-aligned in bright orange and the values in one column.

### Changed: command help cards list every argument; usage errors are boxes
- `cl secret mv <luggage> <name or index> <new name>` (`smv`) renames a secret and refuses to overwrite an existing one.
- The help card of a single command (`cl file icat -h`, `cl help scat`, and the same at the prompt) is a quick reference:
  titled with the real syntax (`cl create <luggage_path> [--fido2-nopin | --fido2-pin | --tpm-machine | --tpm-os]`), a
  one-line Summary, one short row per argument (`<luggage_path>`) and option, and a copy-pasteable Example; labels are
  orange in every help box. Group cards (`cl help sign`) show every mandatory argument, `<luggage_path>` included. A command
  run with missing, extra or unknown arguments (`cl icat`, `cl sign file.c`) prints a one-line error box (`Missing: <file>
  (got file.c as <luggage_path>).`) followed by that card, and exits with status 2 as before.

### Changed: FIDO2 credential user id
- New FIDO2 credentials use user id and name `cryptoluggage` (relying-party id `cryptoluggage` too), replacing the former
  `cryptoluggage-fido2-user-v1`. Existing credentials keep working: unlock finds any resident credential of the
  relying party, and enrolment reuses one if present.

### Changed: `cl create` exits after creating
- `cl create` makes the Luggage and exits; `--exit-after-create` is removed (it is the only behaviour now). Open the new
  Luggage with `cl open`, which re-checks the passphrase or key just set before anything is added.

### Verified on real hardware: FIDO2 enrolment and unlock
- Tested successfully with a real YubiKey (no PIN set, touch-only) on a real Luggage, besides the software authenticator
  used by the test suite. Not yet exercised on real hardware: PIN-protected keys and several keys on one Luggage.

### Changed: FIDO2 keyslots are `fido2-nopin` and `fido2-pin`
- `cl key add <luggage> --fido2-nopin | --fido2-pin` and `cl create <path> --fido2-nopin | --fido2-pin` replace `--fido2`, which is
  refused with a one-line message naming the two. `fido2-nopin` is touch only (refused on a key that forces a PIN, `alwaysUv`);
  `fido2-pin` is touch + the key's PIN (refused if the key has no PIN: set one with `ykman fido access change-pin`; cryptoluggage never
  sets it). A key has one PIN; both kinds share one credential (a CTAP 2.1 key keeps a secret per mode). Each FIDO2 slot row carries a public `uv` hint (touch only / PIN), so unlock tries the right mode first (PIN Luggage: the PIN prompt and one touch); a slot without the hint tries
  touch-only first and, if no slot opens, retries asking for the PIN and one more touch; a wrong PIN is offered once, never twice. The on-disk slot
  type stays `fido2` (no format change; existing slots keep working) and `key list` shows `fido2-nopin` / `fido2-pin`. At the
  prompt the bare words are `key add fido2-nopin|fido2-pin`. Implemented and tested against the software authenticator only:
  PIN-protected keys are not yet verified on real hardware.

### Changed: `cl key add` takes one flag per kind of key
- `cl key add <luggage> --password | --fido2-nopin | --fido2-pin | --tpm-machine | --tpm-os | --tpm-session` (`--pass` is a short form of
  `--password`) replaces `--type` / `--mode`, in the same style as `cl create --fido2-nopin | --fido2-pin | --tpm-machine | --tpm-os`. At most
  one kind may be given; `--no-auth` still only goes with `--tpm-machine` / `--tpm-os`. With no kind, `key add` is still the
  guided step-by-step wizard. At the prompt the same kinds are bare words or flags (`key add fido2-nopin`, `key add tpm-machine`,
  `key add --tpm-os`, `key add pass`). The old spellings (`--type`, `--mode`, `key add tpm machine`, `key add fido`) are
  refused with a one-line message pointing at the new flags.

### New: `cl create --fido2-nopin | --fido2-pin | --tpm-machine | --tpm-os` (a Luggage with no passphrase)
- `cl create <path> --fido2-nopin`, `--fido2-pin`, `--tpm-machine` or `--tpm-os` (also `cl luggage create`) make a Luggage whose only keyslot is a hardware one. After a typed `HARDWARE` confirmation (TPM kinds; the FIDO2 kinds are confirmed by the touch) it enrolls the key
  or TPM with the same flow as `key add`, checks that it opens the file on its own, and only then removes the temporary
  passphrase used while creating. Any failure deletes the new file. A session-only TPM slot is not offered. `cl open` on such a
  Luggage never asks for a passphrase and, if the hardware fails, says so instead of prompting.

### Removed: recovery-code keyslot
- The recovery-code keyslot type (`key add --type recovery`) and its printable PDF sheet are removed, together with the
  `pdf` extra (fpdf2/pypdf). Nothing about the file format changes: a recovery slot was an ordinary passphrase slot.

### Fixed: importing a headerless name,text CSV row
- `secret import` of a plain two-column CSV row whose text is `key: value` lines (e.g. `user: me` / `pass: x`) now
  creates one identity with sibling typed fields (`user`, `pass`) instead of a single `value` field holding all the
  text, whose later lines printed at a deeper indent. Text with any other line, duplicate keys or no such lines is
  still kept verbatim in one `value` field.

### Changed: clearer FIDO2 enrolment and `key list`
- `key add fido` announces each touch ("Touch your security key now (touch 1)...") and acknowledges it ("Touch 1 received."),
  so it is clear whether a touch registered.
- `key list` shows a hardware key's DETAILS as "touch only" or "touch + PIN" (was "uv discouraged, unconfigured").

### Changed: no plaintext write counter in the file
- The plaintext params row no longer mirrors the central index's generation, and `cl info` / `Luggage.inspect()` no longer
  show `Generation (advisory)`: it told anyone holding the file how many times it had been written. The real rollback
  check never used it (it reads the encrypted index and the signed local record). Files from earlier dev builds that
  still carry the field are read as before and lose it the next time their params row is saved.

### Verified: the FIDO2 keyslot on a real security key (2026-11-02)
- Enrolling and opening through a real YubiKey works (the owner tested it); until now it had only run against the
  software authenticator.

### Changed: shorter `key add fido` confirmation
- The warning before the typed `TRUST` is now two short sentences (touch-only access; a lost or reset key disables its slot in every Luggage) instead of one long paragraph.

### Layout
- The manual's sources moved to `doc/manual/` (`content/` pages, `tools/` build hooks, `source/` original images);
  container files live under `container/` (`docs/Containerfile`, `legacy-migrate/Containerfile`) and work with podman
  or docker alike (`CONTAINER=docker make docs`; `migrate-legacy.sh` picks podman, else docker).
- `make dist [REF=<tag>]` builds the sdist and wheel for PyPI from a clean `git archive` inside a container (twine check,
  wheel-contents check, install-and-run smoke test); uploading stays manual.

### New: the manual (mkdocs-material)
- The README is now a short landing page; the full manual lives in `doc/manual/` and is published to GitHub Pages from a separate `gh-pages` branch (only the sources are in the main branches)
  (<https://miguelinux314.github.io/cryptoluggage/>): usage, the security model with diagrams, a post-quantum analysis
  of every algorithm choice. `make docs` builds it in a podman container
  (`container/docs/Containerfile`), `make docs-serve` previews it.
- Every example in the manual is run for real at build time (`doc/manual/tools/`): a fenced block of `$ cl ...` lines is
  executed in a throw-away sandbox and its actual output, colours included, is embedded, so the docs cannot drift.

### New: the creating node's hostname is stored with each keyslot
- Every keyslot records `hostname` (the node that created it, `platform.node()`) inside its encrypted private_info, shown
  as "host" in `key list`. Informational only: never used to unlock, no way to edit it. A re-keyed passphrase slot
  (`change_passphrase`) takes the hostname of the node that re-keyed it.
- No format change (still format_version 2): 4.0.1 reads 4.0.0 Luggages (slots show no host, "-"), and 4.0.0
  passes the extra private_info field through untouched.
- `key list` shows each keyslot's id compacted to its first 3 bytes (6 hex chars) so a row fits a narrow terminal;
  `key remove` accepts that short id, or any unique prefix of at least 4 characters, as well as the full one.
- `key remove` no longer asks for the passphrase (or a FIDO2 re-touch) from a TPM/FIDO2 session: a lost passphrase must
  not block cleaning up its keyslot. The typed confirmations and the never-remove-the-last-keyslot rule still apply;
  `key pass` still asks for the current passphrase.
- `key add pass` is accepted as a short form of `key add password`.
- `key rm` is now accepted as a short form of `key remove` (same arguments; `key remove` still works; the group
  help lists it as "(short: rm)").

## v4.0.0 - 2026-10-31

Security-hardening pass covering the whole ROADMAP.md "Hardening" section (17 items). Major
version bump: a few of these are breaking behavior changes, called out below.

### Changed: `secret set` (format_version 2) - named identities, menus with pickers, attachments (2026-10-25)
- Identities can have a `name` (stored only when set; `secret cat` and selectors use it, falling back to the `user`
  field). A new secret takes its title from the name given to the command, then asks the identity name, the
  username (Enter reuses the name; otherwise the `user` field defaults to the identity name and `[Tab] for history`
  offers usernames already in the luggage) and a password (Enter generates a random 64-char one from a
  double-click-selectable alphabet and prints it once). Identity names must be unique within a secret (new identity
  and rename both refuse a repeat, case-insensitively). Tab completes readline-style: a single match is completed,
  several are listed; prompts that offer history say `([Tab] for history)`.
  `Add anything else (extra fields, attachments, more identities)? [y/N]` opens the menus.
- Editing goes through two menus with explicit options; a blank answer never means done, it asks again. Secret menu:
  identity number or name (Tab completes) to edit, `n` new, `r` remove (confirmed; never the last one), `d` done.
  Identity menu: field number or name to edit (blank keeps the value, `g` generates a `pass`), `n` new field, `r`
  remove field (not `user`/`pass`), `a` attach a disk file (name defaults to its basename, type to `file`), `x`
  remove an attachment, `m` rename, `d` done. Every change is saved immediately; secrets with attachments can be
  edited now.
- Importing a file or directory (`file import` / `icp`) and attaching a file now say first how much work it is (file
  count, total size, the largest file, expected peak RAM of about 4x that file and about 1.25x its size stored) and
  that Ctrl+C cancels only that import. Ctrl+C rolls back cleanly: a single file or an attachment leaves nothing
  half-written, a directory import undoes the files and folders it had already added, and the session stays open.
- `secret cat` shows attachments (text inline, images via kitty's icat, binary noted). `secret export --secret NAME
  [--identities a,b]` exports one secret, or only the chosen identities.
- Also in this series: `file cat` / `file icat`, `secret import --replace`, `cl create --exit-after-create`, the
  password-less rollback quick status in `cl info` (valid / unverified), the local state directory moved to
  `$XDG_CONFIG_HOME/cryptoluggage`.

> **Naming note (2026-10-13):** the structural-privacy/PQ-identity redesign described throughout this section was
> numbered `format_version` **4** from when it first shipped until today, when it was renumbered to **2** for
> continuity, reusing the number freed up when the ORIGINAL `format_version` 2 (the older, unrelated
> symmetric-manifest/envelope-keyslot design described in the entry just below) was removed entirely. Every
> `format_version 4` mention below this note, in entries dated before today, refers to the SAME current format -
> it is simply under its old number; these entries are left as written rather than silently edited, matching this
> project's own convention for its historical narrative (see `ROADMAP.md`/`skills/luggage/SKILL.md` for the same
> note). `LuggageParams.current_format_version` and `.supported_format_versions` are `2` and `(1, 2)` as of today,
> not `4`/`(1, 4)`.

### New: attachment content read/write, reserved field-name conventions, richer CSV export/import (2026-10-13)
- `Luggage.set_secret_attachment`/`get_secret_attachment`/`remove_secret_attachment` (Python API, no CLI editing
  flow yet) finally give `model.Attachment` a working content path - until now it was data-model-only (structurally
  round-trippable, orphan-cleanup-aware, but with no code anywhere that actually wrote or read bytes). Identity
  selection accepts a positional index or a string matched against the new reserved `Identity.fields["user"]`
  convention.
- Reserved `Identity.fields` keys, documented (never enforced - `fields` stays fully open-ended): `"user"` (the
  identity's own name/label), `"pass"` (its main secret value), `"otp"` (a TOTP/HOTP seed). Reserved
  `Attachment.type` values for SSH/GPG key material (an attachment, not a field - binary, arbitrary size):
  `"ssh_private_key"`/`"ssh_public_key"`/`"ssh_certificate"`/`"gpg_private_key"`/`"gpg_public_key"`.
- `esecrets`/`isecrets`: format_version 2 now exports/imports a richer CSV shape by default (one row per
  secret/identity, header `secret_name,type_or_site,identity_index,fields_json,attachments_json`) that losslessly
  covers every identities/fields/attachments combination - the old "secret skipped, too rich to flatten" warning
  is gone. A new `attachments_dir` argument saves/reads attachment files alongside the CSV
  (`attachments_dir="/dev/null"` explicitly discards attachment content while keeping its metadata). A plain,
  headerless two-column file (the legacy flat shape) is still read exactly as before, detected by the header row
  alone - old exports/scripts keep working. format_version 1 unaffected (always the plain two-column shape).

### Removed: the symmetric signing primitive (`sign()`/`verify_signature()`); "two derived keys, one job each" (2026-10-13)
- `Luggage.sign()`/`verify_signature()`, their HKDF-derived signing key, AAD builder, and local per-device nonce
  state (and therefore the `signing-state-<hash>.json` local-state file - nothing creates it any more) are deleted
  from the library entirely, along with the two test classes that exercised them. This had already been removed
  from the CLI surface on 2026-10-10; this finishes the job at the library level, where it remained reachable only
  via direct Python API calls and tests.
- `sign_identity()`/`verify_identity_signature()` (the ML-DSA-87 identity primitive) is now cryptoluggage's only
  signing capability. format_version 1 Luggages have no signing capability at all as a result - they never had
  `luggage_id` either, so this removes a prior inconsistency rather than creating a new gap.
- Design rationale, now the project's standing convention for any future per-purpose key: a format_version 2
  Luggage derives exactly two working keys from its one master secret - the master key (confidentiality only) and
  the ML-DSA-87 identity seed (integrity/authenticity only, public half == `luggage_id`) - never mixing the two.
  The removed symmetric key was a third, strictly weaker key doing a job the identity already did better.

### New: TPM keyslot hygiene - automatic session cleanup, OS-incompatibility detection, "no extra key" opt-in (2026-10-13)
- Every successful open now automatically revokes any of this Luggage's own session-scoped TPM keyslots that were
  enrolled on this machine but have expired (a different boot than the one that created them) - a session-scoped
  auth secret lives only in tmpfs, so once its creating boot is gone the keyslot can never unseal again; leaving
  it enrolled was pure clutter. Never touches a session keyslot enrolled on a different machine.
- Every successful open also proactively checks every enrolled `os`-bound TPM keyslot that still has a local auth
  secret here, and shows a compact, informational `<>`-framed nudge ("Key \<id\> is not compatible with the current
  OS") for any that can no longer be unsealed - almost always a kernel/bootloader/Secure Boot change since
  enrollment. Never blocks the already-successful open.
- New opt-in: `key add tpm machine|os --no-auth` seals with PCR match alone as the only gate - no local
  auth-secret file at all, nothing to lose/sync/leak. Refused for `session` (PCR state is normally identical
  across an ordinary reboot, so a PCR-only slot would not actually expire at reboot the way a real session slot
  must - enforced, not just discouraged). This is a deliberate single-factor tradeoff for a single-user machine's
  threat model, not a default - the existing PCR+auth-secret behavior is unchanged unless `--no-auth` is passed.
  Protocol-level: `protocol.py`'s `POLICY_PCR_ONLY` is now an explicitly-accepted container shape alongside
  `POLICY_PCR`, with a new `require_auth` wire field.

### New: `generation` exposed as a plaintext, advisory field on the params row (2026-10-13)
- `cl info` (and `Luggage.inspect()`'s `info["generation"]`) now shows the central index's generation counter
  directly, without a passphrase, as a `Generation (advisory)` row. This came out of re-examining the rollback
  detector: its real verification (`_check_and_update_rollback_detector`) is asymmetrically signed, so checking a
  *signature* never needs the passphrase, but the generation number being compared always did, since it only ever
  came from the encrypted central index - the asymmetric signing therefore bought no actual passphrase-less
  verification for the rollback check itself. `LuggageParams.generation` fixes that for external, best-effort
  observation: a plaintext mirror of the index's generation, synced on every `CentralIndex.write()` via the new
  `_sync_generation_to_params_row`.
- **Deliberately not authoritative**: this field is forgeable by anyone with file-write access (no master key
  needed), and the real rollback check never reads it - it always re-derives generation from the authenticated
  central index. This is an accepted, not accidental, limitation: a bare in-file counter can never prove the whole
  file wasn't restored from an older, validly-signed-at-the-time backup (that needs an independent reference held
  elsewhere); it only lets an external observer who kept their own earlier reading of this field notice a decrease
  since then. No new privacy regression either - the local rollback-detector record already stores generation in
  cleartext via its own plain `json.dump`.

### Removed: format_version 2 entirely; `upgrade_format()` now targets format_version 4
- format_version 2 (the symmetric-manifest predecessor to format_version 4's structural-privacy
  redesign) is deleted outright, not just deprecated: it can no longer be **created** (already
  true once `current_format_version` moved to 4) **or opened** at all
  (`LuggageParams.supported_format_versions` is now `(1, 4)`, was `(1, 2, 4)`). It never shipped
  in a real release, so this is a code-removal, not a migration. The `--format-version` CLI flag
  is gone with it (nothing left to choose between). `Luggage.upgrade_format()`/`cl luggage
  upgrade` is repointed from its old 1 -> 2 target to **1 -> 4** - the only remaining upgrade,
  converting every plain-string secret into a flat `model.Secret` (one identity, one field named
  `value`) along the way. An **existing** format_version 1 or format_version 2 file is otherwise
  unaffected by this change - only format_version 2 can no longer be *opened* at all; nothing
  about format_version 1 changes.
- Several real bugs, pre-existing or newly introduced, surfaced by this removal and by actually
  exercising format_version 4 at realistic scale for the first time: a decoy-cycling bug that
  could tear apart an orphaned multi-node chain (`LuggageIntegrityError` on a later `check()`);
  automatic compaction was never wired into ordinary secret/file writes, only into a passphrase
  change; `Luggage.clone_to()`/`backup` hardcoded format_version 2 as its clone target; `Luggage.
  inspect()`'s `file_row_count` used a non-negative-id heuristic that is meaningless for
  format_version 4's fully-random node ids (now reports `None` for format_version 4 instead of a
  misleading number); a downgraded-params bricking check only looked at format_version 2's old
  keyslot location, missing format_version 4's. See ROADMAP.md's "format_version 2 removed
  entirely" entry for the full list and fixes.

### Removed: keyslot labels; new: DEVICE column, recovery gets its own type
- The human-typed key label (added earlier this cycle) is gone: `key rename` no longer exists, the guided `key
  add` no longer asks for one, and `key list` drops its LABEL column. In its place, every keyslot now always
  carries a `device_id` (previously optional/TPM-only `None`): `we:tb:ra:in` for a passphrase, `tpm:<hostname>`
  for the TPM, `fido:<product>:<fingerprint>` for a hardware key, `dr:yp:ap:er` for a recovery code - shown in
  `key list`'s new DEVICE column. A recovery-code keyslot now records its own `type: "recovery"` (was
  `"passphrase"`), so it reads apart from an ordinary passphrase once the Luggage is open (pre-unlock, the two
  remain indistinguishable by design). The private_info field `created` is renamed `creation_date`.
- A session-scoped TPM keyslot's local auth secret now also records `creation_boot_hash` (a hash of the boot it
  was created on); opening a Luggage prunes any session-scoped local secret whose boot no longer matches, so
  "session" (documented as "works until reboot") is now enforced by cryptoluggage itself, not only by
  `$XDG_RUNTIME_DIR`'s own lifecycle.

### New: redesigned top-level help screens, and a general-to-specific `key`/`tpm` command surface
- A bare `cl` no longer dumps the full command-group listing: it shows the logo, then a box titled `Syntax: cl
  <command>` (only "Syntax:" itself in the accent color, the actual syntax in plain text, with a "Commands:"
  sub-header ahead of its rows) naming the four commands needed to get going (`create`, `open`, `info`, `help`).
  `cl help` (and `-h`/`--help`, and an unrecognized command) show the fuller picture: the logo, then a box
  titled `Syntax: cl help <command>` listing the command groups (the secret/file top-level shortcuts are no
  longer inlined there - still fully working, still discoverable via `-v`/`cl help secret`/`cl help file`). A
  group's own section (`cl key`, `cl help file`, ...) states its real usage as its box's title/footer, and on
  the command line every row inside is copy-paste-ready with `<luggage_path>` already in it (the interactive
  prompt never shows it there - implicit inside an already-open session). `cl open`/`cl create`/`cl info` (not
  `--json`) also open with the logo, then exactly what they always showed. The logo itself now leads with a
  padlock (locked; an open one replaces it, with no other text, right after a successful unlock's status line,
  which now reads `*click*` rather than `*click* (unlocked!)`). Every group's one-line purpose (shown in the
  group-listing box) was also tightened to a compact "what does this group do" phrase (e.g. `luggage`: "vault
  file management").
- `key`'s command surface is flattened to four general verbs - `list`, `add [<type>] [<mode>]`, `remove
  [slot_id]`, `pass` - replacing the four type-specific `add-passphrase`/`add-hw-key`/`add-tpm`/`add-recovery`
  and three type-specific `remove-passphrase`/`remove-hw-key`/`remove-tpm` commands (`key add` alone is still
  the full guided wizard; given a type, it skips straight to that type's own flow - `key add tpm machine`
  enrolls a machine-bound TPM key with no prompts beyond its own typed confirmation; `key remove` with no id
  lists every keyslot, regardless of type, and asks). `key passwd` is renamed `key pass`. The TPM **service**
  commands (`install`/`uninstall`/`info`, machine-level, no luggage path) move out of `key` into their own new
  top-level `tpm` group (`tpm install`/`tpm uninstall`/`tpm info`) - enrolling/removing a TPM keyslot itself
  stays under `key` (`key add tpm <mode>`, `key remove`), since that's per-luggage like every other keyslot op.
  None of the retired spellings keep an alias.
- `cl create` shows a 16-column strength bar (colored red/amber/green) plus an uncalibrated bit estimate, now
  also with a ballpark offline-crack-time estimate next to it (e.g. "~57 bits (est. years to crack)") - a
  named interval (seconds/hours/days/months/years/"the age of the universe"), not a specific digit count, from a
  fixed, documented, attacker-favorable guess-rate assumption against this library's own default Argon2id cost,
  halved in effective bits to also assume a quantum attacker's Grover-algorithm speedup - not a live benchmark.
  `cl help create`/`cl create -h` explain the assumption in full (Argon2id cost, the quantum halving, the
  dictionary-attack caveat) without needing external docs; the bar itself stays terse. Right after the
  passphrase is typed, in place of the old length-only warning sentence; the
  Luggage is still never created until the passphrase is confirmed to match.
- A group's own section (`cl help key`, `cl help file`, ...) is titled `Syntax: cl help <group> <subcommand>`,
  with a "Subcommands:" sub-header (the top-level group listing keeps "Commands:"); each CLI-surface row is the
  complete, copy-paste-ready command line, with only the subcommand word itself in bold. An individual
  command's own card (`cl help create`, `cl help key add`, `cl <command> -h`, ...) is titled the same way
  (`Syntax: cl help <command>`, not the bare command name as before), has no "Commands:" sub-header of its own,
  and groups its Summary/Usage/per-option rows into three blank-line-separated blocks; a "Same as: <equivalent
  command>" row some cards used to show is gone (redundant with `-v`'s "Top-level shortcuts" listing). No box
  prints wider than the terminal any more - a label or value that would overflow it is wrapped onto
  continuation lines instead.

### New: recovery code (`key add-recovery`)
- A printable, random 160-bit recovery code as an ordinary passphrase keyslot, written to an A4 PDF (code, check group,
  QR, risk statement, instructions) and never shown on the terminal or stored. The PDF can optionally be encrypted with a
  password you type (AES-256, PDF 2.0 standard security handler). `cl open` accepts the code as printed (case, spaces and
  dashes ignored, check group optional, typo detection). Also offered by the guided `key add`. Needs the optional
  `fpdf2` (`pip install 'cryptoluggage[pdf]'`).

### Tests
- Opt-in `test/test_tpmd_sudo.py` (root only, `CRYPTOLUGGAGE_SUDO_TESTS=1`): real install/uninstall/status of the TPM
  daemon; `test/test_tpm_hardware.py` (`CRYPTOLUGGAGE_HW_TESTS=1`): the TPM keyslot against the real chip. Regular runs
  skip both and print a reminder. The FIDO2 keyslot is not yet tested on real hardware (hw key pending).

### Removed: `create_new`'s `allow_pbkdf2` escape hatch and format_version=1 creation
- Creating a brand-new Luggage with `kdf="pbkdf2"`, or at `format_version=1`, is no longer supported at all -
  both `Luggage.create_new()` calls always raise `InvalidLuggageParamsError`, with no override (the
  `allow_pbkdf2` parameter is gone from `create_new()`'s signature entirely - passing it now raises
  `TypeError`, not a silently-ignored no-op). `upgrade_format()` keeps its own, separate `allow_pbkdf2`
  escape hatch unchanged, for preserving an *existing* pbkdf2 Luggage's kdf across a format upgrade - that
  remains the one legitimate "pbkdf2 only for the upgrade migration" path. Opening, re-keying, or
  format-upgrading an *existing* pbkdf2 or format_version=1 Luggage is completely unaffected either way.

### New: format_version 4, a structural-privacy redesign (experimental, opt-in only)
- `cl create <path> --format-version 4` (or `Luggage.create_new(..., format_version=4)`) creates a Luggage on a
  new on-disk format: random node ids reshuffled on every write, decoy writes alongside every real one, and a
  structured `Secret` (`model.Secret`/`Identity`/`Attachment`: a type/site plus zero-or-more identities, each
  with open-ended typed fields and zero-or-more named attachments) instead of a plain string per secret.
  **format_version 2 stays the default and is completely unaffected** - no existing command's behavior changes
  with no flag given; format_version 4 is reachable only through this explicit opt-in.
- `secret set|cat|ls|rm|info` work against a format_version 4 Luggage (`set` is a guided prompt flow: type/site,
  then fields per identity, then optionally more identities); `secret qr`, `secret export`/`import` (CSV), and
  editing an existing secret's attachments are not yet implemented for format_version 4 and refuse clearly
  instead of crashing or misbehaving. `file`/`key`/`luggage` commands already work unmodified.
- No migration path exists yet from an existing format_version 1/2 Luggage to format_version 4 - it is create-only
  for now. See `ROADMAP.md`'s "PQ identity signing + structural privacy redesign (format_version 4)" section for
  the full design and status.

### Removed: signature chaining (`prev_signature`) from `sign()`/`cl sign`
- `Luggage.sign()`/`verify_signature()` drop the `prev_signature` parameter and the record's
  `prev_record_hash` field entirely - the Luggage no longer has any opinion on ordering a sequence of
  signatures. `cl sign <file>`/`cl sign verify <file> <signature>` lose `[prev_signature]` the same way. A
  caller that wants a tamper-evident sequence embeds its own predecessor reference directly in the next
  message it signs. `cl sign info`'s "Chain" row is gone (there was never anything to show there). This
  primitive's symmetric, passphrase-required verification behavior is otherwise unchanged.

### New: PQ identity signing - `luggage_id` becomes a verifiable public key (format_version 4, opt-in)
- For a `format_version=4` Luggage (still strictly opt-in - `create_new()`/`cl create` keep defaulting to
  format_version 2), `luggage_id` is now the hex-encoded raw ML-DSA-87 (FIPS 204) public key (5184 hex chars)
  instead of a plain `uuid.uuid4().hex`. New API: `Luggage.sign_identity(message, timestamp=None) -> dict`
  (asymmetric; raises `InvalidLuggageParamsError` on a non-format_version-4 Luggage) and module-level
  `verify_identity_signature(public_key_hex, message, record) -> bool` - verifiable by anyone holding only the
  bare public-key hex string, with no passphrase, no open Luggage, and no `.lug` file at all. This coexists
  with (does not replace) the existing symmetric `sign()`/`verify_signature()`. New
  `LuggageParams.luggage_id_is_identity_key` property.
- New dependency floor: `cryptography>=48` (previously unpinned) - the minimum version shipping
  `cryptography.hazmat.primitives.asymmetric.mldsa`.
- New CLI commands: `cl sign export-identity <luggage_path> <output_file>` (writes the full public key, no
  passphrase needed) and `cl sign verify-identity <file> <signature_record_file> (--luggage-path <path> |
  --public-key <hex> | --public-key-file <file>)` (verifies with only a public key - no passphrase prompt, no
  `.lug` file needed for `--public-key`/`--public-key-file`). `cl info`/`cl sign info` show a short
  `sha256:`-prefixed fingerprint instead of the raw 5184-char value for a format_version 4 Luggage;
  `--json` output is unaffected.
- Internal: every local-state filename keyed by `luggage_id` (the signing-state and rollback-detector files in
  `luggage.py`, and `tpm_keyslot.py`'s TPM auth-secret file) now hashes it to a fixed-length token first,
  instead of using it raw - a 5184-char value would otherwise overflow a filename (`NAME_MAX` on most Linux
  filesystems). Any pre-existing local-state file for a Luggage created before this change becomes unreachable
  under its new filename - harmless (matches this project's existing "missing local state is never an error"
  design).

### Breaking (format_version 4 default) + removed: symmetric signing CLI ("clean setup")
- `LuggageParams.current_format_version` is now `4` (was `2`) - a bare `cl create`/`Luggage.create_new()`
  with no `format_version` argument creates a format_version 4 Luggage. Pass `--format-version 2`/
  `format_version=2` explicitly for the previous, far more widely-exercised format. Does not affect any
  already-existing file.
- `cl sign`/`cl sign verify` now always use the ML-DSA-87 identity primitive (`sign_identity()`/
  `verify_identity_signature()`), format_version 4 only - refuse cleanly (no crash) on format_version 1/2.
  `cl sign verify` absorbs `cl sign verify-identity`'s own options (`--luggage-path`/`--public-key`/
  `--public-key-file`, no passphrase needed) under the shorter name; `verify-identity` is gone.
  `cl sign info` is gone outright (no replacement). The symmetric `Luggage.sign()`/`verify_signature()`
  primitive itself is unchanged and still used internally by format_version 2's rollback detector, but is
  no longer reachable from `cl` at all.
- The local rollback detector now also uses the identity primitive for format_version 4: verifying a
  stored record needs only the public `luggage_id`, never the master secret (format_version 2's rollback
  detector is unchanged, still symmetric).
- `cl info`'s detailed Luggage info box gains a "Master key" row (format_version >= 2 only, needs an open
  session): the master key's length and entropy in bits - always the full key size, since it's a
  CSPRNG-random value wrapped by keyslots, never derived from the passphrase itself.
- Several CLI help screens previously said "Syntax: cl help <group> <subcommand>" even when reached via a
  bare group name or a trailing `-h` (never through the `help` command) - now says "Syntax: cl <group>
  <subcommand> -h" for those two paths instead. Also fixed a related, independently-found bug: a
  hand-written argparse subcommand's own usage/error lines showed its internal registry name (e.g.
  `cl sign-export-identity`) instead of the name the user actually types (`cl sign export-identity`).

### Fixed: `cryptoluggage-tpmd` could refuse every operation on systemd < 256
- The generated systemd unit relied on `PrivateTmp=disconnected` (a systemd >= 256 directive) to give the daemon a
  writable scratch directory; on an older systemd (e.g. Ubuntu 24.04's 255) that line is silently ignored, so
  `ProtectSystem=strict` left `/tmp` read-only and every `hello`/seal/unseal failed with a generic
  `internal`/`Internal error.` (`cl key tpm info` showed `TPM reachable: None`). The unit now always sets
  `RuntimeDirectory=cryptoluggage-tpmd` (honoured by every systemd version) instead of depending on `/tmp`; a
  filesystem/sandbox failure now fails closed with a real reason instead of an unhandled exception, and `cl key tpm
  info`/`key add-tpm` show the daemon's actual error instead of `None`.

### Fixed: `cl create` on an existing path now refuses before asking for a passphrase
- Previously, `cl create <path>` for a path that already exists would prompt for and confirm a passphrase first,
  only then find out from `Luggage.create_new()`'s own check that the file already existed. It now checks existence
  immediately and refuses with the same message, before reading any passphrase at all.

### New: `key list` shows a DIFFICULTY column
- The table is now titled "Keyslots - independent ways to unlock this Luggage's secrets and files" so it reads
  as what it protects, not just an abstract list. DIFFICULTY is a conservative, ballpark ESTIMATED CRACK TIME
  (the same seconds/hours/days/months/years/"the age of the universe" bucket scale the strength bar uses while
  typing a passphrase) against a passphrase/recovery slot's own KDF cost alone, assuming a reference passphrase
  at this project's own recommended strength (the real passphrase's entropy is never knowable after enrollment -
  only the KDF cost is, since it's stored in plaintext in the slot) - "-" for FIDO2/TPM, which have no KDF
  concept at all. Argon2id is scaled relative to this library's own default cost; PBKDF2 against a real-world
  GPU benchmark anchor (WPA2/hashcat-style figures) - comparing the two side by side during development caught
  a real modeling bug where PBKDF2 looked harder to attack than Argon2id, backwards from reality.

### Command groups (breaking: command names changed)

The command surface is restructured into six groups - `secret`, `file`, `luggage`, `key`, `sign` and
`util` - on both the one-shot CLI (`cl <group> <subcommand> <luggage_path> [args]`) and the interactive
prompt (`<group> <subcommand> [args]`). Every command, alias and flag is now kebab-case (the underscore
duplicates `upgrade_format`, `key_add`, `trust_machine`, `tpm_status`, ... are gone). The secret and file
commands stay available as top-level words exactly as before (`scat`, `sls`, `sset`, `srm`, `qr`, `esecrets`,
`isecrets`, `ls`, `tree`, `icp`, `ecp`, `mv`, `rm`, with their aliases), now also as one-shot CLI commands
(`cl scat <luggage_path> <name>`); so do `compact`, `check`, `backup`, `upgrade-format`, `passgen` and `sign`.
See "Command reference" in the README for the tree.

- **Removed, with no aliases:** `keys` -> `key list`; `key-add` -> `key add-passphrase`; `key-revoke` -> `key
  remove-passphrase|remove-hw-key|remove-tpm [slot_id]` (by type: a `slot_id` of another type is refused, and no
  `slot_id` removes the only slot of that type, or lists them if several - every guard of the old command
  still applies); `trust-hw-key` -> `key add-hw-key`; `trust-machine`/`trust` -> `key add-tpm`; `repass` and
  `passwd` -> `key passwd`; `upgrade` (CLI) -> `luggage upgrade` (`upgrade-format` stays as the prompt/top-level
  name); `tpm-install`/`tpm-status`/`tpm-uninstall` -> `key tpm install`/`info`/`uninstall` (machine-level: no
  luggage path or passphrase; also available at the prompt, with the same typed confirmation); `verify-signature` ->
  `sign verify`. The entries below describe the commands under the names they had when they were added.
- **`key add-tpm` needs exactly one level:** `machine` (PCR 0-3), `os` (PCR 4,7) or `session` (unbound but
  ephemeral: tmpfs secret, gone at the next reboot), as a bare word at the prompt or a `--flag` on the CLI; none or
  several enrolls nothing. The old persistent PCR-unbound level (bind none, not session) can no longer be created
  through the CLI (the library's `Tpm2Factor` still supports it, and existing slots keep working).
- **`utility` is `util`**; its subcommands (`passgen`, `help`, `info`, `quit`) also stay available as top-level words.
  `keys` is silently accepted as another spelling of the `key` group (not listed anywhere).
- **Main help** lists the groups plus the top-level secret and file commands in one box (no footer text); `-v` expands
  every group; a command's help card now shows its whole first docstring paragraph as the summary (it used to be cut
  after the first line, spilling the rest outside the box).
- **`key list` is a table** with column headers (ID, TYPE, DETAILS, CREATED (UTC)); the summary line is printed below it.
  `key list --identify` reports which slot the connected FIDO2 key opens in a line under the table.
- **`cl info`** shows `Keyslots (public)` for a format-2 file without a password - only what the file's plaintext
  structure reveals (passphrase-shaped, TPM container, other = hardware key; inferred, unauthenticated) - and the exact
  `Keyslots` counts by type wherever a password was given (the box printed after unlocking, the prompt's `info`,
  `cl info --check`).
- **`luggage backup` writes a new, independent Luggage** (new password asked twice, new luggage id and master key,
  contents copied): TPM and hardware-key keyslots do not carry over (a warning says so before the prompt). The exact
  snapshot is still `Luggage.backup()` in the library. New `Luggage.clone_to(dest, new_passphrase)`.
- **`luggage check` reports the rollback check** (as at open) and fails on INVALID; there is no chain verification
  command, because the Luggage tracks no chains.
- **Every key has a human label, and `key add` is a guided wizard.** `key add` asks for the label, then the type
  (`password`, `tpm` or `fido`), then the type's options (today only the TPM's scope: machine, os or session), then
  continues as the dedicated command does. `key add-passphrase`/`add-hw-key`/`add-tpm` take `--label` (asked for when
  missing); `cl create` asks for the first passphrase's label (default `password`); `luggage upgrade` and a passphrase change
  keep a label. The label (1-64 printable characters) lives inside the encrypted private_info; `key list` has a LABEL column
  (`-` for keys enrolled before). Library: `enroll_keyslot(factor, label=)`, `create_new(key_label=)`,
  `upgrade_format(key_label=)`, `validate_key_label()`. A regression test checks that no AES-GCM nonce repeats among all
  ciphertexts under a master key across creation, enrollment, passphrase changes, revocation and upgrade.
- **`key rename <id or label> [--label X]`** changes a key's label (library: `rename_keyslot(slot_id, label)`): only the slot's
  encrypted private_info is rewritten (fresh counter nonce, padded); the key keeps its id and keeps opening the Luggage. A slot
  without a label has the empty one (`list_keyslots()` always has a `label`).
- **Keyslot `label` is now `private_info`, padded.** The encrypted per-slot description (type, device fingerprint,
  creation time, factor-specific fields) is stored under the field name `private_info` and padded to at least 512
  bytes of plaintext (256-byte steps above that), so its encrypted length no longer differs between passphrase,
  hardware-key and TPM slots. Files written earlier (field `label`, unpadded) are still read and keep working; only
  newly enrolled slots are padded. The slot's public `params` and `wrapped_key` still hint at the kind of factor
  (a passphrase's KDF settings, a TPM container's readable structure). `list_keyslots()` reports an unreadable one
  as `private_info_error` instead of `label_error`.
- **Unlock status lines** finish with the outcome: `Trying the TPM... *click*` (followed by the open-padlock logo) or `... Error (reason) -
  falling back to a passphrase`; the same for the FIDO2 key and for the passphrase (`Unlocking with the
  passphrase...`). On a terminal an animated `◐ ◓ ◑ ◒` indicator with the elapsed seconds runs while the key, the TPM or
  the key derivation is working (it steps aside for the touch and PIN prompts); when output is not a terminal it prints
  plain text only.
- **`sign` signs a file's contents:** `sign <file>`, `sign verify <file> <signature>` (exit code 1 when
  invalid), `sign info`. The old message-as-string argument is gone; the JSON record format is unchanged.
- **New `info` in every group:** `secret info`, `file info`, `luggage info` (the existing `cl info`), `key list`
  (keyslot list plus a summary by type), `sign info` (local signing state, no key material), `util info` (the
  System info box).
- **Help:** `cl`/`cl -h`/`help` list the groups; `-v` expands them; `help <group>`, `<group> -h` and
  `help <group> <subcommand>` show one group or command. The prompt also accepts `--flag` spellings of optional
  arguments.
- **Fix:** the guard that refuses removing a keyslot down to only a session-scoped TPM slot read a key
  (`scope`) that TPM slots do not report (`auth_scope`), so it never fired; it does now.
- **`cl sign` is redirectable:** on the command line the JSON record is the only thing it writes to stdout (the
  System info/Luggage info boxes and the passphrase prompt go to stderr), so `cl sign <luggage_path> <file> >
  record.json` saves exactly the record.
- The word `force` is accepted at the prompt as `--force` by `secret export`, `file extract`, `luggage backup` and
  `key remove-*` (`true`/`false` keep working); `luggage backup`'s overwrite refusal now exits 1 on the command
  line like the other refusals. argparse's own error output names commands as the user typed them (`usage: cl
  key remove-tpm ...`), never by their internal registry names.

### Breaking changes

- `Luggage(path)` on a nonexistent path now raises `FileNotFoundError` instead of silently
  creating a new Luggage there. Use `Luggage.create_new()` explicitly.
- `cl open --legacy` no longer performs the migration directly: it now always refuses and
  points at the sandboxed `docker/legacy-migrate/migrate-legacy.sh` tool instead. The Python
  API's `legacy=True` still works but is deprecated.
- `Luggage.create_new()` on an existing path now raises `FileExistsError` instead of printing
  a message and calling `sys.exit()`.

### New: format version 2 (opt-in)

- AES-256-GCM with every token's associated data bound to its row id, role and format
  version, plus an authenticated manifest - detects a row being deleted, injected, or
  swapped by someone with write access to the file but not the passphrase.
  `Luggage.create_new(..., format_version=2)`.
- Secrets and the encrypted filesystem tree are stored as JSON instead of pickle.
- New `cl upgrade-format` command / `Luggage.upgrade_format()`: in-place, same-passphrase,
  atomic migration of an existing format version 1 Luggage to format version 2.
- New rollback detector: a small local (per-machine, passphrase-derived) record that warns if a
  format version 2 Luggage's contents look older than what this machine has seen before -
  mitigates the whole file being replaced with a stale, complete backup. Local trust anchor,
  not a cryptographic guarantee - see the README.

### New: Argon2id (opt-in)

- `Luggage.create_new(..., kdf="argon2id")` / `change_passphrase(..., kdf="argon2id")`: a
  memory-hard alternative to the default PBKDF2, tuned for long-term local secret storage.

### New commands

- `cl check`: decrypts and validates every entry in a Luggage without modifying anything.
- `cl backup <dest_path>`: writes a consistent snapshot of a Luggage using SQLite's own
  online backup API (safe even while the Luggage is open), not a raw file copy.

### Hardening (no behavior change for existing usage)

- `change_passphrase` is now atomic (single transaction) and `passwd` backs up first.
- CSV export/import fixed (proper quoting) and hardened (0600 permissions, refuses to
  overwrite by default).
- KDF parameters are now validated with clear errors instead of asserts.
- `--legacy` unpickling now goes through a restricted unpickler even when used at all.
- Passphrases can be captured as `bytes`/`bytearray` (in addition to `str`) and explicitly
  zeroed after use, instead of only ever existing as an unscrubbable Python `str`.
- `SecretsDict`/`Secret` reprs no longer show plaintext contents.
- Guarded against a symlink-loop hang in directory import; `esecrets`/`isecrets` handle
  malformed CSV rows gracefully instead of crashing.
- Moved from `os.urandom` to `secrets.token_bytes` for salt generation too (IVs/nonces
  already used it).

See `README.md`'s "Security model" section for the full rationale behind each of these.

### Follow-up refinements (same pre-release cycle)

- New Luggages - both `cl create` and the Python API's `Luggage.create_new()` - now always
  default to the latest format_version and strongest kdf this cryptoluggage version supports
  (currently format_version 2, `argon2id`) - `LuggageParams.current_format_version`/
  `default_kdf` are a deliberately moving target across releases, bumped whenever a new
  format_version or KDF ships. cryptoluggage's backward-compatibility guarantee is, and
  remains, that a file created today keeps opening forever - never that the *default* for a
  newly-created file stays pinned to whatever was newest when it first shipped. Pass
  `format_version=1` explicitly if you specifically need the older format.
  - **Creating new pbkdf2-derived key material (`kdf="pbkdf2"`) is now deprecated and refused
    by default**, for `Luggage.create_new()` AND `Luggage.upgrade_format()` alike:
    `kdf="pbkdf2"` raises `InvalidLuggageParamsError` unless `allow_pbkdf2=True` is also
    passed, which then emits a `DeprecationWarning` - meant only for a genuinely
    memory-constrained device where tuning down Argon2id's memory cost isn't practical
    either. `cl create`/`cl upgrade-format` have no flag for pbkdf2 at all. Simply *opening*
    an existing pbkdf2 Luggage keeps working exactly as before, unaffected.
  - **`change_passphrase` and `upgrade_format` both now default to this cryptoluggage
    version's current strongest kdf/settings, regardless of what the Luggage used before** -
    not "preserve whatever it had" any more. A routine `passwd` or `upgrade-format` is now
    also an opportunity to bring an old/weaker kdf (PBKDF2, or Argon2id with old/small
    settings) up to today's best. Pass `change_passphrase(..., params=...)` or
    `upgrade_format(..., kdf=..., allow_pbkdf2=...)` explicitly to keep the current
    kdf/settings instead.
  - **`cl passwd` now also upgrades the Luggage's format_version to the latest supported, by
    default, when it isn't there already** - asks for an explicit typed confirmation sentence
    first (separate from the new passphrase itself), aborting the whole command with nothing
    changed if declined. CLI-only: the Python API's `change_passphrase()` keeps its existing
    constraint that `format_version` cannot change through it; there is still no single API
    call that does both (call `upgrade_format()` then `change_passphrase()` yourself, same as
    `passwd` does internally, for the same effect from Python).
  - Added top-level `cl repass <luggage_path>` and `cl upgrade <luggage_path>` commands - one-
    shot equivalents of `cl open` followed by `passwd`/`upgrade-format` and `quit`, for
    scripting without entering the interactive shell. Exit code `0` on success (including
    `upgrade`'s "already at the latest format_version" no-op case), non-zero if declined or
    failed.
  - Added an `info` command to the interactive shell (same boxes as `cl info <path>`, plus the
    rollback detector's check result with no extra passphrase prompt - the session is
    already authenticated). `cl open`/`cl create` now also print it automatically once, right
    as the interactive session starts.
  - `cl info`'s rollback-detector presence and `--check` verification are shown as a single
    "Rollback check" row, one of three terse, color-coded words once a verified comparison is
    available (`--check`, the interactive shell's `info`, or the `cl open`/`cl create`
    auto-display): green "valid" (a verified record at or before the current generation),
    amber "not present" (no verifiable local record at all - a new machine, cleared local
    state, or a legitimate passphrase change since, never a confirmation prompt by itself),
    or red "invalid" (a genuinely detected rollback - new `_BOX_ERROR_STYLE`, stronger than
    the amber WARN nudge Format version/KDF use). Without a verified comparison (bare
    `cl info`, no `--check`, no passphrase asked), only presence is known: colorless
    "present" or amber "not present". New `Luggage.rollback_check_at_open`: the check as
    observed right when a normal open/create happened, before the local record's own
    self-heal write - what the interactive `info` command and the auto-display actually read,
    since a live re-check afterwards would always just report "valid" once the record has
    healed.
  - The Luggage info box now leads with Name, Luggage ID, SHA-256, Format version, and
    Rollback check - identity and trust at a glance - before Size/Files/KDF.
  - The KDF row is no longer colored OK/WARN - Format version's own coloring already carries
    that nudge, and `cl create`/`passwd`/`upgrade-format` all default to the best KDF
    alongside the best format_version anyway, so a separate KDF color just repeated it.
  - `cl open` now recommends upgrading (`passwd`/`upgrade-format`) when the Luggage isn't yet
    on the strongest format_version/kdf this cryptoluggage version supports - a brief,
    amber-colored single line including a concrete, just-measured benchmark of how long
    deriving a key with the current strongest Argon2id settings takes on this machine right
    now (a small spinner covers the wait), rather than an abstract "this may be slow". New
    `LuggageParams.benchmark_argon2id_seconds()` classmethod.
  - Fixed a real bug surfaced while making this change: an *absent* `format_version`/`kdf`
    field (every file predating those fields) was being resolved through the same "caller
    didn't specify, use today's default" logic as a brand-new file, instead of the fixed,
    structural "absent always means format_version 1 / kdf pbkdf2" fact it actually is - so
    old files would have silently been reinterpreted as the new default and failed to open.
    `LuggageParams.loads()` and the `legacy=True` pickle-reconstruction path now resolve an
    absent field to `1`/`"pbkdf2"` explicitly, independent of `current_format_version`/
    `default_kdf`. `Luggage.upgrade_format()`'s own `kdf` parameter similarly now defaults
    explicitly to `"pbkdf2"` (unchanged from its documented behavior) rather than silently
    tracking the new default.
  - `cl info`'s "Rollback check" row now appears for every format_version, not just 2 - shown
    as `N/A (format v1)` rather than silently omitted when there's genuinely no rollback
    detector to report on.
- Added a stateless, chainable signing primitive: `Luggage.sign()`/`verify_signature()`,
  `cl sign`/`cl verify-signature`.
- Replaced random AES-GCM nonces (for the signing primitive and the core v2 cipher alike)
  with deterministic, never-repeating counters, removing the ~2^32-encryptions-per-key
  volume ceiling random nonces carry. Purely internal - no format or API changes, no effect
  on existing files.
- format version 2 Luggages now keep a single signed local "rollback detector" record (in this
  machine's local, per-Luggage state directory, keyed by `luggage_id`), refreshed on every
  `open`/`change_passphrase`/`upgrade_format`: a signed snapshot of the same public fields
  `cl info` shows (name, format_version, kdf, luggage_id, file_size_bytes, with keys in
  alphabetical order) plus the manifest's internal *generation* counter, signed with the
  general-purpose `sign()` primitive. A **missing or unverifiable local record is always
  silently tolerated** - a fresh one is simply (re-)written, with no confirmation prompt (a
  deleted record is something a human would already notice). The only thing that raises
  `PossibleRollbackDetected` is a verified record reporting a generation higher than the
  Luggage's current one - i.e. the file looks like it was rolled back to an older backup.
  `Luggage(...)` gained `accept_rollback`/`update_rollback_detector` kwargs, replacing the
  earlier `accept_new_chain`/`require_signature_chain`/`extend_signature_chain` kwargs and the
  now-removed `SignatureChainNotEstablished` exception - an append-only, hash-chained record of
  every open was tried first, but only ever re-verified its last two entries in practice and
  added complexity without adding real tamper-evidence over a single record; the
  rollback-detecting generation check was always the part actually pulling weight.
- Added `cl info <path>` / `Luggage.inspect(path)`: prints publicly-visible information
  (format version, KDF, luggage_id, row counts) about a Luggage without asking for a
  passphrase. Shows two boxes, styled with `prompt_toolkit` (the same TUI library used
  elsewhere in the CLI), one right after the other - a "System info" box (hostname,
  Python/cryptoluggage/cryptography versions) and, if a path was given, a "Luggage info" box -
  sharing one column width so they still line up with each other; `<path>` is optional
  (system info only); `--json` prints only the Luggage's own info as JSON. The format version
  is shown alongside the release it's supported since (e.g. "2 (cryptoluggage >= v4.0.0)").
  Each box uses rounded corners, a centered title, right-aligned labels, no divider line
  between the title and its rows, and the project's established orange accent throughout.
- `Luggage.inspect(path)` / `cl info` now always reports (format_version >= 2 only) whether
  THIS machine has any local rollback-detector record for the Luggage at all -
  `"rollback_record_present"` / the "Rollback check" row showing colorless "present" or amber
  "not present". Needs no passphrase, just a local file-existence check.
- Added `Luggage.check_rollback_detector()`: a read-only primitive that reports whether this
  machine's local rollback-detector record shows the Luggage's current generation as behind
  what was previously recorded, without updating the record the way a regular `open` does -
  returns `{"rollback_detected", "current_generation", "recorded_generation"}`.
  `Luggage(...)` gained `update_rollback_detector=False` to open without touching the local
  record at all, so a caller can inspect it afterwards with no side effects. Exposed as
  `cl info --check <path>` (the one `cl info` option that asks for a passphrase, since
  verifying the record needs the signing key) - genuinely read-only: no local state is written
  by `--check`.
- `cl info`'s System info section now lists Python's version too, reordered as Hostname,
  Python version, cryptoluggage version, cryptography version. Added `-v`: query
  PyPI for the latest released cryptoluggage/cryptography versions and color those two rows
  OK (green, up to date), WARN (amber, older than the latest release), or magenta (installed
  is numerically *ahead* of the latest published release - a dev/pre-release build, its own
  distinct state, not lumped into either OK or WARN) - PEP 440-aware comparison throughout,
  not a plain string one. The only case where `cl info` touches the network at all, off by
  default, degrading to "latest: unknown - offline?" rather than erroring if unreachable. The
  Format version row is now always colored OK/WARN too (no flag needed - purely local): green
  if already the best this cryptoluggage version supports (format_version 2, `argon2id`),
  amber otherwise - a nudge towards `cl upgrade-format`/re-running `passwd` with
  `kdf="argon2id"`, not a claim that the current choice is unsafe. (KDF itself is colorless -
  see above.) New dependency: `packaging` (PEP 440 version comparison).
- `Luggage.inspect(path)` / `cl info`: the file's path is now reported as `"name"` (its base
  file name, not the full path - public information about the Luggage itself, not about
  where it happens to live on this particular machine) instead of `"path"`, shown as a
  "Name" row. Added `"sha256"` (hex digest of the whole file, shown as a "SHA-256" row) - a
  fingerprint for comparing copies without opening either one. Both the box and `--json` now
  report only the file count ("Files" row / `"file_row_count"`), not the total row count
  (which included internal bookkeeping rows like the parameters/manifest entries) - `--json`
  still excludes the raw `"row_ids"` list itself (an internal implementation detail).
- Fixed `pip install -e .` being broken by setuptools mistaking `docker/` for a second
  top-level package.
- Both command surfaces - the interactive shell's ~22 commands and the top-level one-shot CLI's
  `repass`/`upgrade` - are now registered through a small, vendored, reusable
  `cryptoluggage/autofire.py` library instead of the old hand-rolled `AutoFire`/`name_to_fun`
  dispatcher, closing the ROADMAP.md "Unified command-definition system" item. User-visible
  effects:
  - Interactive `help` (and `help <command>`) now shows commands grouped into 5 category boxes
    (Secrets, Files, Luggage management, Signing, Utility), styled like `cl info`'s boxes,
    instead of one long flat list.
  - `cl --help`/`cl -h`/bare `cl` now show the same kind of boxed, categorized overview for the
    top-level CLI, instead of argparse's default flat listing; individual subcommands' own
    `-h` (`cl repass -h`, `cl open -h`, ...) is unchanged.
  - `cl repass`/`cl upgrade` are now generated from the same registration `passwd`/
    `upgrade-format` already have (rather than hand-wired `elif` branches) - identical CLI
    behavior, just no longer duplicated by hand for future promotions.
  - Minor: shell-typed boolean flag arguments (e.g. `esecrets out.csv true`) now accept
    `true/1/yes/on` / `false/0/no/off` - slightly narrower than the previous
    `1/true/yes/y/force/--force` vocabulary (`y`/`force`/`--force` no longer parse as `true`
    when typed at the interactive prompt; unaffected via the CLI's own `--force`-style flags,
    which never used that vocabulary anyway).
  - Fixed `exit_luggage`/`quit`: now actually calls `Luggage.close()` (its docstring always
    claimed this but the code didn't) - surfaced by the new registry holding a reference cycle
    back to the open Luggage (self.fire's registered bound methods reference `self`), which
    would otherwise defer the file unlock to the next cyclic GC pass instead of running it
    deterministically, same reasoning as the existing `SecretsDict`/`EncryptedFS` weakref
    back-references to `Luggage`.
  - `cl --help`'s "Luggage management" section now lists `open`/`create`/`info` before
    `repass`/`upgrade` - the primary commands read first, the one-shot shortcuts as an
    addendum.
  - The interactive shell's own dispatch-layer feedback ("Unrecognized command", "Invalid
    parameters for command", "Secret ... not found") is now shown in the same rounded-corner,
    orange-accent box style as `cl info`/`help`, via a new `_print_message_box` helper, instead
    of a bare `print()` - driven by autofire's own `UnknownCommandError`/`SurfaceError`/
    `ArgumentError` exception hierarchy (each a `CommandError` subclass) rather than
    re-deriving which case occurred by hand.
- `cl info`'s "Rollback check" row, without `--check`, now shows `present (unverified: run
  with --check)` instead of colorless `present` - only "present"/"unverified" colored blue
  (a nudge that real verification is one flag away, not just a fact), the rest of the text
  left uncolored. New `_BOX_INFO_STYLE` (`"#3399ff bold"`), and `_print_box` rows can now
  carry a list of `(style, text)` fragments instead of one plain string, for this kind of
  mixed-color value within a single row.
- **`cl info -v` is gone - PyPI version lookups (`cryptoluggage`/`cryptography`) are now
  automatic by default**, both for `cl info` and the interactive shell's `info` command (and
  its auto-display on `cl open`/`cl create`). New `-q`/`--quiet` flag (`cl info`) and
  `quiet=true` param (interactive `info`) opt back out. This is affordable now because lookups
  are cached for the rest of the calendar day, in a small JSON file under the platform's
  per-user cache directory (`CRYPTOLUGGAGE_CACHE_DIR` overrides it, same pattern as the
  rollback detector's `CRYPTOLUGGAGE_ANCHOR_DIR`) - repeated calls the same day no longer
  re-hit the network. A failed lookup is never cached, so the next call still retries rather
  than staying "unknown" until tomorrow.
- `cl info`'s Luggage info box: **Files** now leads right after **Name** (previously near the
  bottom, next to Size); new **Secrets** row (secret count) shown when the session is
  authenticated - `cl info --check` or the interactive shell's `info` command - since, unlike
  Files (visible from row roles alone, no passphrase needed), the secret count requires
  decrypting the Luggage. Never shown for a bare, unauthenticated `cl info`.
- Every top-level CLI command's own `-h`/`--help` (`cl open -h`, `cl info --help`, `cl repass
  -h`, ...) is now boxed like `cl info`/the interactive `help` command, instead of argparse's
  plain default text - built from the same `argparse` parser/`help=` strings for
  `open`/`create`/`info` (single source of truth, no separate copy), or from the same
  `autofire.Command` metadata the sectioned `cl --help` overview already uses for `repass`/
  `upgrade` (which have no long-lived parser object of their own). The interactive shell's own
  `help <command>` now shows this exact same card (a `Summary`/`Usage` box) instead of its
  previous plain bold-name-then-text rendering - without the `cl ` prefix, since inside that
  already-open session you type the bare command name (`passwd`, not `cl passwd`); the `cl `
  prefix is kept for the top-level `repass`/`upgrade`/`open`/`create`/`info`, which genuinely
  are typed that way.
- **Luggages are now compacted, automatically and atomically, so deleted secrets and files
  actually give their space back.** Deleting or replacing an entry frees pages inside the
  `.lug` file but never shrank the file itself; a heavily-churned Luggage could stay many
  times larger than its contents. New `Luggage.compact(force=False)`, and a new `compact`
  command on both surfaces (interactive, and one-shot `cl compact <luggage_path>`).
  - **Automatic trigger** (format_version 2 and up): after a mutating operation, once at least
    25 of them have happened since the last compaction **and** reclaimable space is at least
    10% of the file size. Both conditions, never either alone - the 25 operations are a
    cooldown limiting how often a whole-file rewrite is even attempted, and the 10% decides
    whether it is worth doing once that cooldown has elapsed. Deciding costs two `PRAGMA`
    reads, so if there is still little to reclaim nothing happens and the check simply runs
    again on the next operation. Recorded in a new authenticated-manifest field,
    `last_compacted_generation`. format_version 1 has no manifest and never auto-compacts;
    `compact(force=True)`/`cl compact` still work for it.
  - **Atomic**, with the same "either the old or the new state, never a torn one" guarantee
    `change_passphrase` already has - but via temp-file + `os.replace()` rather than a single
    transaction, since `VACUUM` cannot run inside a transaction at all: the compacted copy is
    built with `VACUUM INTO` alongside the original (which is not touched at all until the
    very end, so an interruption before then is a pure no-op), integrity-checked, and only
    then swapped in. A failed automatic compaction warns and is skipped - the operation that
    triggered it has already committed, and is never turned into an error by it.
  - `passwd` and `upgrade-format` now compact unconditionally at the end: they already rewrite
    every row and take a backup, so the marginal cost is small.
  - `cl info` gained a **Reclaimable space** row (bytes and %), and `Luggage.inspect()` a
    matching `reclaimable_bytes` key. Unauthenticated like Size/Files: it reads sqlite's own
    freelist bookkeeping, nothing encrypted, so no passphrase is needed - and no `VACUUM` has
    to be run just to find out what one would save.
- **Envelope encryption (LUKS-style), now part of what `format_version` 2 is.** A
  format_version 2 Luggage's master key is a genuinely random, independent key rather than
  whatever the passphrase derives to; it is stored wrapped once per enrolled *keyslot*, in a
  new row whose structure has to be plaintext (the master key isn't known yet when an unlock
  attempt starts) but whose meaningful fields are each encrypted: `wrapped_key` under that
  slot's own key-encryption key, `label` under the master key itself. Unlocking derives the
  factor's KEK and tries it against every slot in turn, taking whichever authenticates - the
  same trial approach LUKS uses, and what lets a keyslot store nothing identifying a key or a
  device in the clear, not even which *kind* of key it is (the slot's type lives inside the
  encrypted label, and nowhere else).
  - **Why**: it is the groundwork for unlocking a Luggage with a hardware security key
    (FIDO2) or the TPM, each of which becomes one more `KeyslotFactor` subclass plugging into
    the same wrapping/storage/unlock/integrity machinery - those keyslot types themselves are
    still to come. It also makes a passphrase change cheap: the master key never changes, so
    only one keyslot is rewrapped and not a single content row is rewritten.
  - New API: `Luggage.enroll_keyslot(factor)`, `revoke_keyslot(slot_id)`, `list_keyslots()`,
    `find_keyslot_for_factor(factor)`, `Luggage.envelope_active`, and the
    `KeyslotFactor`/`PassphraseFactor` abstraction. New commands `keys`, `key-add` and
    `key-revoke`, on both the interactive shell and the one-shot CLI.
  - **Not a separate, independently-versioned switch.** An earlier iteration of this work made
    the envelope optional, marked by its own `envelope_version` parameters field and activated
    by a standalone `enable_envelope()`/`enable-envelope`. That was folded into
    `format_version` 2 itself before v2 ever shipped in a release: **format_version 2 =
    AES-256-GCM + authenticated manifest + envelope/keyslots, always, with no opt-out**, and
    `format_version` 1 is untouched by any of it (no envelope, forever, exactly as it always
    has been). There is consequently no `envelope_version` field, no `envelope=` argument to
    `Luggage.create_new()`, and no `enable_envelope`/`enable-envelope` command: **upgrading a
    Luggage to format_version 2 and giving it keyslots are now one single operation**,
    `upgrade_format()` / `upgrade-format`, which re-encrypts every row under a fresh random
    master key and writes the initial passphrase keyslot in the same transaction.
  - The last remaining keyslot cannot be revoked - a Luggage with no keyslot has no way in at
    all, and there is no passphrase fallback to drop back to. Note that revoking a keyslot
    removes a way *in*; it does not re-key the contents. There is deliberately **no** "deep"
    master-key rotation operation: it was designed and then dropped, because any keyslot whose
    factor isn't physically present at rotation time (a hardware key not plugged in) would be
    silently lost rather than carried forward.
  - Integrity: the keyslot row is covered by the authenticated manifest via a new
    `keyslots_digest` field, so deleting or corrupting a keyslot is detected at the next open -
    the same protection every other row already had. The digest is cached per open session and
    refreshed only when this code itself enrolls or revokes, rather than re-hashing the row on
    every write.
  - `Luggage.check()` now also reports `keyslot_count` and verifies every keyslot label.
    `Luggage.inspect()`/`cl info` deliberately report nothing about keyslots at all: whether a
    Luggage has an envelope is exactly what its **Format version** row already says, and how
    many ways into it exist stays behind the passphrase, in `keys`.
  - `Luggage.create_new()`/`upgrade_format()`'s `kdf`/`argon2_*` arguments now actually apply
    to the keyslot they create (which, for a format_version 2 Luggage, is the only thing left
    that derives anything from the passphrase); they were previously ignored there, leaving
    every initial slot on the library defaults regardless of what was asked for.
  - Fixed along the way, applicable to every Luggage: a failed open now releases the advisory
    file lock for *any* failure reason, not just malformed parameters - retrying after a wrong
    passphrase could previously raise `LuggageInUseError` instead of failing cleanly.
- **FIDO2 hardware security key as a keyslot** - the first concrete `KeyslotFactor` built on
  top of the envelope/keyslot machinery above. A YubiKey or similar can now be enrolled
  (`trust-hw-key`) as an additional, independent way to unlock a format_version 2 Luggage,
  alongside (never instead of) your passphrase.
  - Not an authentication mechanism: the device is used purely as a non-extractable PRF via
    the FIDO2 `hmac-secret` extension - the same pattern `systemd-cryptenroll --fido2-device`
    uses for LUKS. Every Luggage a key is enrolled into shares one resident (discoverable)
    credential on that key; nothing about which device or credential is enrolled is ever
    stored in the clear, matching every other keyslot type.
  - **Touch-only by default, no PIN/UV required** - a deliberate trade against PIN-entry
    friction, explicitly accepted as narrowing the security boundary to "the key is present
    and someone touched it" for a permanently-plugged-in key; stated plainly in
    `trust-hw-key`'s confirmation text and the README, not as a footnote. A key whose own
    policy (`alwaysUv`, or a PIN already configured) escalates past this still works -
    `trust-hw-key` classifies and warns about this drift risk at enrollment time, from a
    no-touch capability check.
  - `cl open` tries an enrolled FIDO2 key automatically before falling back to a passphrase
    prompt, gated on device presence/count and a PIN-retry budget so it never turns an
    almost-locked-out key into an actually-locked-out one without being asked
    (`--no-fido2`/`--fido2`/`--fido2-device`, `CRYPTOLUGGAGE_NO_FIDO2`;
    `CRYPTOLUGGAGE_FIDO2_TIMEOUT=<seconds>` overrides the 30s touch deadline). The device the
    gates checked is the one the open then uses (no second enumeration in between); a
    Ctrl-C during the touch wait is reported as cancelled, not as a timeout; and a failed
    attempt names why (no credential on this key, wrong PIN, no touch, UV state possibly
    changed since enrollment).
  - The UV-consistency post-check applies wherever "does this key open this slot" is asked
    (unlock, `keys --identify`, the revocation re-auth guard, and `trust-hw-key`'s
    already-enrolled check - so a key whose PIN/UV state drifted since enrollment can be
    re-enrolled rather than refused as a duplicate). A FIDO2 slot whose label is damaged
    still opens (the label is not load-bearing; `keys` reports it as `label_error`).
  - New module `cryptoluggage/fido2_keyslot.py` (`Fido2Factor`, `Fido2Interaction`) - the
    `fido2` package is imported lazily throughout, so a Luggage/session with no FIDO2 slot
    never pays for it.
  - The non-passphrase-session re-authentication guard (originally scoped to the passphrase
    slot alone) is broadened: revoking any keyslot other than the one that opened the current
    session, from a session with no passphrase slot, now also needs a fresh re-verification.
  - **Packaging**: the Python floor is raised to `>=3.10` and `fido2>=2.0,<3` is now a plain
    dependency (not an optional extra) - `cl info` gained a "Hardware key support" line.
  - New `test/fake_fido2.py`: a software CTAP2.1 authenticator (real `python-fido2` client
    code runs against it - CBOR, `ClientPin`, the `hmac-secret` extension's real ECDH/AES) for
    testing the whole flow without real hardware.

### New: TPM keyslot and its access broker (`cryptoluggage-tpmd`)

- New keyslot type: `trust-machine`/`trust` (`cl trust-machine <luggage_path>` one-shot form
  not provided - it is a shell-only command, since installing/trusting is a consequential
  action best done inside an explicit interactive session) seals the Luggage's master key
  directly inside the local TPM (`Tpm2Factor`, a `KeyslotFactor` subclass - not an
  `AEADKeyslotFactor`, since TPM sealing already provides AEAD-equivalent protection on its
  own). `--bind none|machine|os` optionally binds the seal to this machine's PCR state
  (firmware/Secure-Boot settings, or the boot chain); `--session` stores the required local
  auth secret in the runtime directory instead of the home directory. `cl open` tries an
  enrolled TPM keyslot automatically before prompting for a passphrase; `--no-tpm`/
  `CRYPTOLUGGAGE_NO_TPM=1` disables this.
- New system service, `cryptoluggage-tpmd`: a small, stdlib-only, socket-activated Unix-socket
  daemon that alone holds `tss`-group access to the TPM, exposing only three operations
  (`hello`/`seal`/`unseal`) scoped exactly to cryptoluggage's own sealed-object format -
  structurally incapable of ever issuing `TPM2_Clear` or any hierarchy/NV/persistence/import/
  export/sign/quote command. Humans join a separate `cryptoluggage-tpm` group (socket access
  only), never `tss`. New CLI commands `cl tpm-install [--print-only] [--uninstall]`,
  `cl tpm-status` (also a shell command; read-only, no root), `cl tpm-uninstall
  [--print-only]` - install/uninstall are CLI-only and require a typed confirmation.
  Debian/systemd only for now; other systems get the install script printed for manual review
  instead of being auto-run. A secondary `DirectBackend` stays available for a caller who
  already has direct `/dev/tpmrm0` access for some other reason (a dev workstation, an
  appliance) - not a security boundary for anyone else, just a convenience route.
- A TPM-unlocked session can no longer silently orphan the passphrase: `cl passwd` and
  `cl key-revoke` on a passphrase keyslot now require typing the current passphrase first when
  the session was not itself unlocked with one.
- `cl info`'s System info box gains a **TPM support** row (which access route, if any, is
  currently available - never touches the TPM itself, just reports whether a route exists);
  `keys` shows a TPM slot's PCR binding/auth scope.
- New modules: `cryptoluggage/tpm_keyslot.py` (the factor and the `Tpm2Backend`/
  `DaemonBackend`/`DirectBackend` seam) and the `cryptoluggage.tpmd` subpackage
  (`protocol.py`/`tpm_ops.py`/`server.py`/`units.py`) - the daemon's wire protocol, the single
  home of every `tpm2-tools` invocation in the project, the socket server, and the systemd
  unit/install-script generator (never executes anything itself).

## v3.1.4 - 2025/12/31

- Added comprehensive documentation into the README.md file.
- Added the `passgen` command to generate strong passwords.
- The `ls` and `tree` commands now filter based on the full path, not just the filename.
- The `qr` command is now aware of invalid usage (too many parameters).

## v3.1.3 - 2025/12/31

- migrated from filelock to portalocker to avoid needing a sidecar .lock file
- added extra integrity checks when opening a luggage
- ensured luggage closure (and locking release) when a bad password is provided
- fixed bug that prevented new secrets from being added (oops!)

## v3.1.2 - 2025/12/14

### New features
- Added command `passwd` to chagne a Luggage's passphrase.
- Added command `es`/`esecrets` to export all secrets into a unencrypted CSV file 
  (`is` command can import this format).

### Enhancements
- The `qr` command now accepts a filter parameter.
- The `icp` command now refuses to overwrite existing secret files; offers manual deletion instead.
- The `icp` command now supports non-broken symlinks.
- Improved filtering of secret files with `ls`: automatic wildcard addition and case insensitivity.
- Normalized the command syntax shown by `help`.
- Enhanced user feedback (including using messages instead of exceptions) in several commands.

### Bug fixes
- Fixed `mv` to prevent overwriting existing secret files, or moving dirs into their own subdirs.
- Trying to access a forbidden file now shows a clear error message instead of a traceback.
- Trying to insert nonexistent paths now shows a clear error message instead of a traceback.
