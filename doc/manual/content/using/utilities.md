# Help

::cl-switch::

<div class="cl-panes" markdown>

<div class="cl-pane cl-pane-gui" markdown>

The web interface has no `help` command: many buttons say what they do when you hover over them, and each tab has a page
of this manual: [Secrets](secrets.md), [Files](files.md), [Signing](signing.md) and [Keyslots](keyslots.md). The System
info box (`cl info`) is on the command line only.

A strong random password is generated inside the secret editor: while editing, press **Generate...** and choose one of the four kinds (length and characters);
it is typed into the secret at the cursor.

::gui-shot gui-generate.png::

</div>

<div class="cl-pane cl-pane-cli" markdown>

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

</div>

</div>
