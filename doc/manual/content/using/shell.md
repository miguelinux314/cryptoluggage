# Interactive shell

`cl open vault.lug` asks for the passphrase, shows the System and Luggage info boxes, and lands on
a prompt. (`cl create` makes the Luggage and exits; open it afterwards.) Every command exists both one-shot (`cl <group> <cmd> <path> ...`) and inside the shell
(`<group> <cmd> ...`, no path: the Luggage is open; options are plain words, `--flags` work too).

```text
$ cl open vault.lug
Passphrase:
◐ Luggage ◑ secret ls
[0] bank/card
[1] bank/checking
[2] web/github
◐ Luggage ◑ scat web/github
◐ Luggage ◑ quit
```

`cl open` on a path that does not exist **raises**; it never creates a Luggage from a typo.

## Shortcuts

| Short | Is | Short | Is |
|---|---|---|---|
| `sls`, `slist` | `secret ls` | `ls`, `fls` | `file ls` |
| `scat`, `sprint` | `secret cat` | `tree` | `file tree` |
| `sset` | `secret set` | `icp` | `file import` |
| `srm`, `rmsecret` | `secret rm` | `ecp` | `file extract` |
| `smv`, `mvsecret` | `secret mv` | | |
| `qr` | `secret qr` | `mv`, `fmv` | `file mv` |
| `es`, `esecrets` | `secret export` | `rm`, `frm` | `file rm` |
| `is`, `isecrets` | `secret import` | | |

Every command, alias and flag is kebab-case.

## Tab completion, several files and wildcards

At the prompt, **Tab** completes command and group names, subcommands, secret names (`scat gi<Tab>`), stored paths
(`cat /docs/n<Tab>`) and, where a command takes a disk path (`ecp`, `icp`), paths on disk. Names with spaces are
inserted quoted.

The commands that only read the luggage take any number of names, and bash-like wildcards (`*`, `?`, `[abc]`;
`*` never crosses a `/`): `cat /docs/*.txt`, `icat /img/*.png 40`, `scat mail*`. `ecp` and `icp` take several
sources and a folder last: `ecp /a.txt /b/c.txt ~/out/`, `icp ~/pics/*.jpg /photos/`. With one source they keep the
plain form (`ecp /a.txt copy.txt`).

## Help

| | |
|---|---|
| `cl` | the four commands to get going |
| `cl help` / `-h` | the command groups; `-v` expands every subcommand |
| `cl help <group>` | one group, each row copy-paste ready |
| `cl help <group> <sub>` | one command: Summary, Usage, then each option |
