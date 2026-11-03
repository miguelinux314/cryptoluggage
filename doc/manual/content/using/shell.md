# Interactive shell

`cl open vault.lug` asks for the passphrase, shows the System and Luggage info boxes, and lands on
a prompt. (`cl create` makes the Luggage and exits; open it afterwards.)

The shell runs on the terminal's alternate screen (like `vim` or `less`): when you quit, everything it showed, secrets
included, is gone from the screen and the scrollback. One-shot commands such as `cl secret cat` print normally. Every command exists both one-shot (`cl <group> <cmd> <path> ...`) and inside the shell
(`<group> <cmd> ...`, no path: the Luggage is open; options are plain words, `--flags` work too).

```text
$ cl open vault.lug
Passphrase:
◐ Luggage ◑ secret ls
[0] bank
[1] github
◐ Luggage ◑ scat github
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
| `qr` | `secret qr` | `mv`, `fmv` | `file mv` |
| `es`, `esecrets` | `secret export` | `rm`, `frm` | `file rm` |
| `is`, `isecrets` | `secret import` | | |

Every command, alias and flag is kebab-case.

## Help

| | |
|---|---|
| `cl` | the four commands to get going |
| `cl help` / `-h` | the command groups; `-v` expands every subcommand |
| `cl help <group>` | one group, each row copy-paste ready |
| `cl help <group> <sub>` | one command: Summary, Usage, then each option |
