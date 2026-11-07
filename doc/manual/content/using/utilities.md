# Help

`cl help` lists the groups, `-v` expands every subcommand, `cl help <group>` shows one group and
`cl help <group> <sub>` (or `<group> <sub> -h`) one command. At the prompt it is `help` and `quit` closes the luggage.

```cl-example
$ cl help
```

```cl-example
$ cl help -h
```

The System info box (versions and the machine's capabilities) is `cl info` with no path; `--json` for machines,
`--quiet` to skip the PyPI lookup. With a path, or at the prompt, `info` shows the Luggage as well.

```cl-example
@boxes
$ cl info --quiet
```

A strong random password is generated inside the secret editor (`secret set`, then `Ctrl+G` in the editor).
