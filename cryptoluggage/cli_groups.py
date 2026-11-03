# -*- coding: utf-8 -*-
"""The command-group layer: `secret`, `file`, `luggage`, `key`, `tpm`, `sign` and `util`.

This sits ON TOP of the vendored autofire registry (which is left untouched): a static table
maps (group, subcommand[, subsubcommand]) to the canonical name a command is registered
under, and `resolve` turns a token list into that canonical name plus the remaining
arguments. It is applied to argv before the one-shot CLI routes it, and to the prompt line
before the REPL dispatches it, so both surfaces share one definition of the tree.

This module only holds data and pure logic (no printing): the boxes that render the tree
live in __main__.py next to the rest of the box-drawing code.
"""

import argparse
import dataclasses
from typing import Optional

from cryptoluggage import autofire


class GroupError(Exception):
    """A bad group subcommand (unknown word, or one only valid on the other surface); the
    message says what is available."""


HELP_FLAGS = ("-h", "--help")
VERBOSE_FLAGS = ("-v", "--verbose")


@dataclasses.dataclass(frozen=True)
class Sub:
    """One user-visible subcommand of a group.

    path: the words after the group name - () for the group's own command (`sign <file>`),
      ("ls",), or ("tpm", "install") for a sub-subcommand.
    command: the canonical registered name it resolves to (on the prompt, and on the CLI
      unless cli_command says otherwise).
    top_level: the kept top-level spellings that are equivalent (display only).
    usage_shell / usage_cli: replace the auto-derived argument usage (words after the path).
    bare_flags: bare words (e.g. `machine`) that are also accepted as `--machine`. An entry
      `word=param` makes `word` / `--word` mean `--param` (`pass=password`).
    removed_words: (token, message) pairs for spellings that no longer exist; the token (a bare
      word or `--option`, with or without `=value`) is refused with that one-line message.
    """
    path: tuple
    command: str
    summary: str
    top_level: tuple = ()
    cli_command: Optional[str] = None
    shell: bool = True
    cli: bool = True
    usage_shell: Optional[str] = None
    usage_cli: Optional[str] = None
    bare_flags: tuple = ()
    removed_words: tuple = ()
    machine_level: bool = False     # no luggage path on the CLI
    aliases: tuple = ()             # extra spellings of path[0] (`key rm` for `key remove`)


@dataclasses.dataclass(frozen=True)
class Group:
    name: str
    purpose: str
    subs: tuple

    def find(self, path: tuple) -> Optional[Sub]:
        return next((s for s in self.subs if s.path == path), None)


# `force` as a bare word (`secret export out.csv force`, `key remove-tpm force`) is the same as
# `--force`; `true`/`false` keep working as positional values through the same parameter.
_FORCE_BARE = ("force",)
_KEY_ADD_OLD_TYPE_MESSAGE = (
    "`key add` no longer takes a type or a mode (--type/--mode, `tpm machine`, `fido`): use one "
    "of --password (or --pass), --fido2-nopin, --fido2-pin, --tpm-machine, --tpm-os or "
    "--tpm-session. No keyslot was enrolled.")
_KEY_ADD_FIDO2_MESSAGE = (
    "`--fido2` no longer exists: use --fido2-nopin (touch only) or --fido2-pin (touch + the key's "
    "PIN). No keyslot was enrolled.")

GROUPS = (
    Group("secret", "secret management", (
        Sub(("ls",), "sls", "List secrets, optionally only those whose name contains a filter.",
            top_level=("sls",)),
        Sub(("cat",), "scat", "Show a secret, given its name or index.", top_level=("scat",)),
        Sub(("set",), "sset", "Create or edit a secret in the editor.", top_level=("sset",)),
        Sub(("rm",), "srm", "Delete a secret, given its name or index.", top_level=("srm",)),
        Sub(("qr",), "qr", "Show a secret and a QR code for its 'prefix: value' lines.",
            top_level=("qr",)),
        Sub(("export",), "esecrets", "Export secrets (all, or --secret NAME [--identities a,b]) to an UNENCRYPTED csv.",
            top_level=("esecrets",), bare_flags=_FORCE_BARE),
        Sub(("import",), "isecrets", "Import secrets from a csv file.", top_level=("isecrets",)),
        Sub(("attach",), "sattach", "Store a disk file as an attachment of a secret.",
            top_level=("sattach",), bare_flags=("replace",)),
        Sub(("extract",), "sextract", "Write a secret's attachments to disk: all into a directory, or one to a file.",
            top_level=("sextract",), bare_flags=_FORCE_BARE),
        Sub(("detach",), "sdetach", "Remove one attachment from a secret.",
            top_level=("sdetach",), bare_flags=_FORCE_BARE),
        Sub(("info",), "secret-info", "Number of secrets and their total size."),
    )),
    Group("file", "encrypted file management", (
        Sub(("ls",), "ls", "List stored files and folders.", top_level=("ls",)),
        Sub(("tree",), "tree", "Show the stored files as a tree.", top_level=("tree",)),
        Sub(("cat",), "cat", "Show a stored file's contents, like cat (nothing written to disk).",
            top_level=("fcat",)),
        Sub(("icat",), "icat", "Show a stored image with kitty's icat (optional --width).",
            top_level=("icat",)),
        Sub(("import",), "icp", "Insert a disk file or folder into the luggage.",
            top_level=("icp",)),
        Sub(("extract",), "ecp", "Extract a stored file or folder to disk.", top_level=("ecp",),
            bare_flags=_FORCE_BARE),
        Sub(("mv",), "mv", "Move or rename a stored file or folder.", top_level=("mv",)),
        Sub(("rm",), "frm", "Delete a stored file or folder.", top_level=("rm",)),
        Sub(("info",), "file-info", "Number of files and folders and their stored size."),
    )),
    Group("luggage", "vault file management", (
        Sub(("create",), "create", "Create a new luggage and start the prompt.", shell=False,
            usage_cli="<luggage_path> [--fido2-nopin | --fido2-pin | --tpm-machine | --tpm-os] [--exit-after-create]",
            top_level=("create",)),
        Sub(("open",), "open", "Open a luggage and start the prompt.", shell=False,
            top_level=("open",),
            usage_cli="<luggage_path> [options]"),
        Sub(("info",), "info", "Show the Luggage info box (needs no passphrase).",
            top_level=("info",),
            usage_shell="[--quiet]", usage_cli="[luggage_path] [options]"),
        Sub(("upgrade",), "upgrade-format", "Upgrade the on-disk format in place.",
            top_level=("upgrade-format",)),
        Sub(("compact",), "compact", "Reclaim unused space in the file.", top_level=("compact",)),
        Sub(("check",), "check", "Decrypt and validate every entry.", top_level=("check",)),
        Sub(("backup",), "backup", "Write a consistent copy of the luggage.",
            top_level=("backup",), bare_flags=_FORCE_BARE),
    )),
    Group("key", "keyslot management", (
        Sub(("list",), "key-list", "List the keyslots, with a summary by type.",
            bare_flags=("identify",)),
        # One boolean per keyslot kind; bare words (`key add fido2-nopin`, `key add pass`) become the
        # flags on both surfaces. The removed --type/--mode/`tpm machine` spellings fail with
        # one clear line.
        Sub(("add",), "key-add",
            "Add a key: --password, --fido2-nopin, --fido2-pin, --tpm-machine, --tpm-os or --tpm-session "
            "(none: step by step).",
            bare_flags=("password", "pass=password", "fido2-nopin", "fido2-pin", "tpm-machine", "tpm-os",
                        "tpm-session", "no-auth"),
            removed_words=tuple(
                [(t, _KEY_ADD_OLD_TYPE_MESSAGE) for t in ("--type", "--mode", "tpm", "fido",
                                                          "machine", "os", "session")]
                + [(t, _KEY_ADD_FIDO2_MESSAGE) for t in ("--fido2", "fido2")]),
            usage_shell="[--password | --fido2-nopin | --fido2-pin | --tpm-machine | --tpm-os | --tpm-session] "
                        "[--no-auth]",
            usage_cli="[--password | --fido2-nopin | --fido2-pin | --tpm-machine | --tpm-os | --tpm-session] "
                      "[--no-auth]"),
        Sub(("remove",), "key-remove", "Remove a keyslot.", bare_flags=_FORCE_BARE,
            aliases=("rm",)),
        Sub(("pass",), "key-pass", "Change the passphrase."),
    )),
    Group("tpm", "TPM broker service management", (
        Sub(("install",), "tpm-install",
            "Install the cryptoluggage-tpmd broker service (asks for sudo).",
            usage_shell="[--print-only]", usage_cli="[--print-only]", machine_level=True),
        Sub(("uninstall",), "tpm-uninstall",
            "Remove the cryptoluggage-tpmd broker service.",
            usage_shell="[--print-only]", usage_cli="[--print-only]", machine_level=True),
        Sub(("info",), "tpm-info",
            "Report which TPM access route this machine has (read-only).",
            usage_shell="", usage_cli="", machine_level=True),
    )),
    # Clean setup (2026-10-10, owner's request - "let's keep just the sign, verify and
    # export-identity porcelain only"): just these three, all backed by the ML-DSA-87
    # identity (format_version 2 only) - the symmetric sign()/verify_signature() primitive
    # and `sign info` are no longer CLI-exposed (see ROADMAP.md).
    Group("sign", "data signing and verification", (
        Sub((), "sign", "Sign a file's contents with this Luggage's ML-DSA-87 identity.",
            top_level=("sign",)),
        Sub(("verify",), "sign-verify",
            "Verify an identity signature using only a public key - no passphrase, no "
            "Luggage file needed.",
            # Shell: this session already has exactly one identity to verify against
            # (self.luggage.params.luggage_id) - no override flags, no choice to make (owner's
            # request: "each luggage uses its own and peace"). The CLI one-shot form has no
            # open session at all, so it keeps its three flags - that's the real external-
            # verifier use case (a separate, low-trust process with no Luggage of its own).
            usage_shell="<file> <signature>",
            usage_cli="<file> <signature_record_file> (--luggage-path PATH | "
                      "--public-key HEX | --public-key-file FILE)"),
        Sub(("export-identity",), "sign-export-identity",
            "Export a format_version 2 Luggage's ML-DSA-87 identity public key to a file "
            "(no passphrase needed).",
            usage_shell="<output_file>", usage_cli="<luggage_path> <output_file>"),
    )),
    Group("util", "system utilities", (
        Sub(("passgen",), "passgen", "Generate a random password.", top_level=("passgen",),
            machine_level=True),
        Sub(("help",), "help", "Show this overview (-v expands it).", top_level=("help",), machine_level=True,
            usage_shell="[<group>|<command>] [-v]", usage_cli="[<group>|<command>] [-v]"),
        Sub(("quit",), "quit", "Close the luggage and leave the prompt.", top_level=("quit",),
            cli=False),
        Sub(("info",), "util-info", "The System info box.", cli_command="info",
            usage_cli="[--json] [--quiet]", usage_shell="[--quiet]", machine_level=True),
    )),
)

GROUP_BY_NAME = {g.name: g for g in GROUPS}
# `keys` is silently accepted as the `key` group (people type it from habit). It is only an entry
# in this lookup table: help, usage lines and the group listing iterate GROUPS, so it is never
# shown anywhere.
GROUP_BY_NAME["keys"] = GROUP_BY_NAME["key"]


def display_words(command: str) -> Optional[list]:
    """The user-visible words of a canonical command name that is only reachable through its
    group (`key-remove-tpm` -> ["key", "remove-tpm"]); None for a top-level name."""
    for group in GROUPS:
        for sub in group.subs:
            if command in (sub.command, sub.cli_command) and command not in sub.top_level:
                return [group.name, *sub.path]
    return None


@dataclasses.dataclass
class Resolution:
    kind: str                       # "toplevel" | "section" | "command" | "error"
    command: Optional[str] = None   # canonical name to run ("toplevel": tokens[0] unchanged)
    args: list = dataclasses.field(default_factory=list)
    group: Optional[Group] = None
    sub: Optional[Sub] = None
    message: Optional[str] = None


def _subs_listing(group: Group) -> str:
    words = []
    for s in group.subs:
        w = " ".join(s.path)
        if w and w not in words:
            words.append(s.path[0])
    return ", ".join(dict.fromkeys(words))


def resolve(tokens, surface: str) -> Resolution:
    """Resolve tokens (argv after `cl`, or one prompt line) against the group tree.

    A token list whose first word is not a group name comes back as kind "toplevel",
    untouched, for the caller's ordinary command lookup. surface is "cli" or "shell".
    """
    tokens = list(tokens)
    if not tokens or tokens[0] not in GROUP_BY_NAME:
        return Resolution("toplevel", command=tokens[0] if tokens else None, args=tokens[1:])
    group = GROUP_BY_NAME[tokens[0]]
    rest = tokens[1:]
    if not rest or rest[0] in HELP_FLAGS:
        return Resolution("section", group=group)
    word = rest[0]
    sub = None
    args = None
    candidates = [s for s in group.subs if s.path and (s.path[0] == word or word in s.aliases)]
    if candidates:
        if len(candidates[0].path) == 1:
            sub, args = candidates[0], rest[1:]
        else:  # sub-subcommand (key tpm ...)
            if len(rest) < 2 or rest[1] in HELP_FLAGS:
                return Resolution("section", group=group)
            sub = group.find((word, rest[1]))
            if sub is None:
                return Resolution(
                    "error", group=group,
                    message=f"Unknown subcommand {word} {rest[1]!r} for {group.name!r}. "
                            f"Available: "
                            f"{', '.join(' '.join(s.path) for s in candidates)}.")
            args = rest[2:]
    else:
        primary = group.find(())
        if primary is not None:
            # `sign <file>`: the group is also the command; a subcommand name (verify/info)
            # wins over a file of that name (`./verify` reaches the file).
            sub, args = primary, rest
        else:
            return Resolution(
                "error", group=group,
                message=f"Unknown subcommand {word!r} for {group.name!r}. "
                        f"Available: {_subs_listing(group)}.")
    if surface == "shell" and not sub.shell:
        return Resolution(
            "error", group=group, sub=sub,
            message=f"`{group.name} {' '.join(sub.path)}` is only available on the command "
                    f"line: cl {group.name} {' '.join(sub.path)} <luggage_path>.")
    if surface == "cli" and not sub.cli:
        return Resolution(
            "error", group=group, sub=sub,
            message=f"`{group.name} {' '.join(sub.path)}` is only available at the "
                    f"interactive prompt (cl luggage open <luggage_path>).")
    if sub.bare_flags or sub.removed_words:
        # On the CLI the first argument is the luggage path: never rewritten (a file may be
        # called `machine`), unless the command is machine-level and has no path at all.
        first = 1 if (surface == "cli" and not sub.machine_level) else 0
        removed = dict(sub.removed_words)
        for a in args[first:]:
            message = removed.get(a.split("=", 1)[0])
            if message is not None:
                return Resolution("error", group=group, sub=sub, message=message)
        targets = {}
        for entry in sub.bare_flags:
            word, _, param = entry.partition("=")
            targets[word] = param or word
        rewritten = []
        for a in args[first:]:
            word = a[2:] if a.startswith("--") else a
            if word in targets and not (a.startswith("--") and targets[word] == word):
                a = f"--{targets[word]}"
            rewritten.append(a)
        args = list(args[:first]) + rewritten
    command = (sub.cli_command or sub.command) if surface == "cli" else sub.command
    return Resolution("command", command=command, args=list(args), group=group, sub=sub)


# --- prompt-side argument binding ----------------------------------------------------------

_BOOL_TRUE = {"true", "1", "yes", "on"}
_BOOL_FALSE = {"false", "0", "no", "off"}


def _coerce(param: "autofire.Param", raw):
    if not isinstance(raw, str):
        return raw
    if param.is_flag:
        low = raw.lower()
        if low in _BOOL_TRUE:
            return True
        if low in _BOOL_FALSE:
            return False
        raise autofire.ArgumentError(f"{param.name!r}: cannot parse {raw!r} as a boolean",
                                     param=param.name)
    if param.type in (str, None):
        return raw
    try:
        return param.type(raw)
    except (TypeError, ValueError) as exc:
        raise autofire.ArgumentError(
            f"{param.name!r}: cannot parse {raw!r} as {param.type.__name__}",
            param=param.name) from exc


def bind_arguments(cmd: "autofire.Command", args) -> dict:
    """Bind a prompt line's arguments to cmd's parameters: positional as always, plus
    `--name`, `--name=value` and `--name value` for any parameter (kebab or snake case; a
    bare `--flag` sets a boolean). `-v` stands for `--verbose` and `-q` for `--quiet`. Only tokens that match a
    parameter are treated as options, so an argument that merely starts with `--` (a secret
    called `--x`) still works as a positional value. Raises autofire.ArgumentError."""
    params = list(cmd.params)
    by_name = {p.name: p for p in params}
    given = {}
    positional = []
    tokens = list(args)
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        i += 1
        for short, long_name in (("-v", "verbose"), ("-q", "quiet")):
            if tok == short and long_name in by_name:
                tok = f"--{long_name}"
        if tok.startswith("--") and len(tok) > 2:
            name, eq, value = tok[2:].partition("=")
            name = name.replace("-", "_")
            param = by_name.get(name)
            if param is not None:
                if eq:
                    given[name] = _coerce(param, value)
                elif param.is_flag:
                    given[name] = True
                elif i < len(tokens):
                    given[name] = _coerce(param, tokens[i])
                    i += 1
                else:
                    raise autofire.ArgumentError(f"option --{name} needs a value", param=name)
                continue
        positional.append(tok)
    free = [p for p in params if p.name not in given]
    if len(positional) > len(free):
        raise autofire.ArgumentError(f"too many arguments (expected at most {len(params)})")
    kwargs = dict(given)
    for param, raw in zip(free, positional):
        kwargs[param.name] = _coerce(param, raw)
    missing = [p.name for p in params if p.required and p.name not in kwargs]
    if missing:
        raise autofire.ArgumentError(f"missing required argument(s): {', '.join(missing)}")
    return kwargs


# --- CLI flags in kebab-case ----------------------------------------------------------------

class KebabFlagFire(autofire.AutoFire):
    """AutoFire whose generated CLI flags are kebab-case (`--slot-id`, not `--slot_id`); the
    parameter names (and the parsed namespace) are unchanged.

    argparse's own error output is also kept in user-visible terms: a grouped command's
    subparser is named after its words (`usage: cl key remove-tpm ...`, never the internal
    `cl key-remove-tpm`), and the top-level usage line (printed on e.g. an unrecognized
    argument) is the generic `cl <group> <subcommand> ...` form instead of a `{scat,...}`
    choice list that would spell out every internal name."""

    def build_argparser(self, prog=None, color=None):
        parser = super().build_argparser(prog=prog, color=color)
        prog = parser.prog
        parser.usage = (f"{prog} <group> <subcommand> <luggage_path> [arguments]  "
                        f"(`{prog} help -v` lists them)")
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction):
                for name, sp in action.choices.items():
                    words = display_words(name)
                    if words is not None and sp.prog.endswith(" " + name):
                        sp.prog = sp.prog[:-len(name)] + " ".join(words)
                for sp in {id(p): p for p in action.choices.values()}.values():
                    for a in sp._actions:
                        old = list(a.option_strings)
                        new = [s.replace("_", "-") for s in old]
                        if new != old:
                            for s in old:
                                sp._option_string_actions.pop(s, None)
                            for s in new:
                                sp._option_string_actions[s] = a
                            a.option_strings = new
        return parser


def is_hidden(cmd: "autofire.Command") -> bool:
    """A command reachable only through its group (`key add-tpm`), not as a top-level name."""
    return bool(cmd.meta.get("hidden"))
