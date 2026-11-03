# Utilities

The `util` group needs no Luggage. `help` and `passgen` are also available at the top level (`cl help`,
`cl passgen`).

## Command group `util`

```cl-example
$ cl help util
```

### passgen

```cl-example
$ cl util passgen
$ cl util passgen --length 8 --alphabet-type alpha
```

```cl-example
$ cl util passgen -h
```

### help

`cl help` lists the groups, `-v` expands every subcommand, `cl help <group>` shows one group and
`cl help <group> <sub>` (or `<group> <sub> -h`) one command.

```cl-example
$ cl help
```

```cl-example
$ cl util help -h
```

### info

The System info box: versions and the machine's capabilities. `--json` for machines, `--quiet` to skip the PyPI lookup.

```cl-example
@boxes
$ cl util info --quiet
```

```cl-example
$ cl util info -h
```
