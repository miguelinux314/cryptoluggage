# Vendored verbatim from a sibling project (autofire)
# (autofire/autofire.py in that project) - a small, dependency-free,
# reusable command-registration library, not cryptoluggage-specific. Do not hand-edit here;
# pull a fresh copy from upstream instead.
"""autofire: register a function once, expose it on an interactive shell and/or a
one-shot argparse CLI, grouped into categories, driven entirely by the function's
signature and docstring.

    fire = AutoFire()

    @fire.command("ls", category="files")
    def list_secrets(path="/"):
        \"\"\"List entries under path.

        Longer help text goes here.
        \"\"\"
        ...

    @fire.command("open", surfaces="cli", resource=open_luggage, result=exit_code_for)
    def open_cmd(luggage, verbose=False):
        \"\"\"Open a luggage file.\"\"\"
        ...

Commands that live as methods on a session/state class can be marked with the
free-standing @autofire.method(...) at class-definition time (no AutoFire
instance needed there at all), then bound and registered in one step once both
an instance and a real registry exist:

    @autofire.section("secrets")     # default category for this class's methods
    class Main:
        @autofire.method("scat")
        def print_secret(self, secret_key):
            \"\"\"Show the contents of a secret.\"\"\"
            ...

    main = Main(...)
    fire = AutoFire()
    fire.expose(main)   # registers scat (and every other @autofire.method on Main)

Shell surface:      fire.dispatch_line("ls /secrets")
CLI surface:        raise SystemExit(fire.run_cli(sys.argv[1:]))
Introspection/tests: fire.commands(), fire.self_check()
"""

from __future__ import annotations

import argparse
import dataclasses
import enum
import inspect
import itertools
import os
import sys
import textwrap
from typing import Any, Callable, Iterable, Iterator, Optional, Sequence, Union

from cryptoluggage import hostos

ALL_SURFACES = frozenset({"shell", "cli"})
_method_order = itertools.count()

_BOOL_TRUE = {"true", "1", "yes", "on"}
_BOOL_FALSE = {"false", "0", "no", "off"}


class CommandError(Exception):
    """Base class for registration errors and shell-dispatch failures.

    dispatch()/dispatch_line() always raise one of the specific subclasses
    below, never this base class directly, so consumers wanting distinct
    handling (e.g. "unrecognized command" vs "invalid parameters") can catch
    UnknownCommandError / SurfaceError / ArgumentError individually instead of
    re-deriving which case occurred from the message text. Registration-time
    errors (duplicate names, unregistered categories, etc.) still raise this
    base class directly, since those aren't a dispatch-time classification
    problem — self_check() is meant to catch those before dispatch ever runs.
    """


class UnknownCommandError(CommandError):
    """dispatch()/dispatch_line(): name/alias doesn't match any registered command."""

    def __init__(self, name: str):
        super().__init__("empty command" if not name else f"no such command: {name!r}")
        self.name = name


class SurfaceError(CommandError):
    """dispatch()/dispatch_line(): the command exists but isn't registered on this surface."""

    def __init__(self, name: str, surface: str):
        super().__init__(f"command {name!r} is not available on the {surface} surface")
        self.name = name
        self.surface = surface


class ArgumentError(CommandError):
    """dispatch()/dispatch_line(): wrong number of arguments, or one that fails to parse/coerce.

    param is the offending parameter's name when the error is about one
    specific argument (a bad value); None for arity errors (missing/too many).
    """

    def __init__(self, message: str, *, param: Optional[str] = None):
        super().__init__(message)
        self.param = param


class UsageError(Exception):
    """Raised, instead of argparse's own print-usage-and-exit, by a parser whose `error` was
    redirected with `raise_usage_errors` - so the caller can show its own styled error and
    help card. message is argparse's text, e.g. "the following arguments are required: a, b"."""

    def __init__(self, message: str, prog: str = ""):
        super().__init__(message)
        self.message = message
        self.prog = prog


def raise_usage_errors(parser: argparse.ArgumentParser) -> None:
    """Make parser (and every subparser under it) raise UsageError rather than print argparse's
    usage/error text and exit with status 2."""
    def error(message, _parser=parser):
        raise UsageError(message, _parser.prog)
    parser.error = error
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for sub in {id(p): p for p in action.choices.values()}.values():
                raise_usage_errors(sub)


@dataclasses.dataclass(frozen=True)
class Param:
    name: str
    required: bool
    default: Any
    type: type
    is_flag: bool
    choices: Optional[tuple] = None


@dataclasses.dataclass(frozen=True)
class Category:
    name: str
    title: str
    order: int


@dataclasses.dataclass(frozen=True)
class _MethodSpec:
    names: tuple
    category: Optional[str]
    surfaces: frozenset
    resource: Optional[Callable]
    result: Optional[Callable]
    meta: dict
    order: int


@dataclasses.dataclass(frozen=True)
class Command:
    name: str
    aliases: tuple
    func: Callable
    category: Optional[str]
    surfaces: frozenset
    summary: str
    detail: str
    params: tuple
    resource: Optional[Callable]
    resource_params: tuple
    result: Optional[Callable]
    meta: dict

    @property
    def names(self) -> tuple:
        return (self.name,) + self.aliases


def _split_doc(doc: Optional[str]) -> tuple:
    if not doc:
        return "", ""
    lines = inspect.cleandoc(doc).splitlines()
    summary = lines[0].strip()
    detail = "\n".join(lines[1:]).strip()
    return summary, detail


def _enum_choices(ptype: Any) -> Optional[tuple]:
    if isinstance(ptype, type) and issubclass(ptype, enum.Enum):
        return tuple(e.name for e in ptype)
    return None


def _params_from_signature(sig: inspect.Signature, skip_first: bool) -> tuple:
    params = list(sig.parameters.values())
    if skip_first:
        params = params[1:]
    result = []
    for p in params:
        if p.kind in (p.VAR_POSITIONAL, p.VAR_KEYWORD):
            raise CommandError(f"*args/**kwargs not supported (parameter {p.name!r})")
        if p.default is inspect.Parameter.empty:
            ptype = p.annotation if p.annotation is not inspect.Parameter.empty else str
            result.append(Param(p.name, True, None, ptype, False, _enum_choices(ptype)))
        elif isinstance(p.default, bool):
            result.append(Param(p.name, False, p.default, bool, True))
        elif isinstance(p.default, enum.Enum):
            ptype = type(p.default)
            result.append(Param(p.name, False, p.default, ptype, False, _enum_choices(ptype)))
        else:
            ptype = type(p.default) if p.default is not None else (
                p.annotation if p.annotation is not inspect.Parameter.empty else str
            )
            result.append(Param(p.name, False, p.default, ptype, False, _enum_choices(ptype)))
    return tuple(result)


def _coerce_scalar(param: Param, raw: str) -> Any:
    if param.is_flag:
        low = raw.lower()
        if low in _BOOL_TRUE:
            return True
        if low in _BOOL_FALSE:
            return False
        raise ArgumentError(f"{param.name!r}: cannot parse {raw!r} as a boolean", param=param.name)
    if param.choices is not None:
        match = next((c for c in param.choices if c.lower() == raw.lower()), None)
        if match is None:
            raise ArgumentError(
                f"{param.name!r}: {raw!r} is not one of {', '.join(param.choices)}", param=param.name
            )
        return param.type[match]
    if param.type in (str, inspect.Parameter.empty):
        return raw
    try:
        return param.type(raw)
    except (TypeError, ValueError) as exc:
        raise ArgumentError(
            f"{param.name!r}: cannot parse {raw!r} as {param.type.__name__}", param=param.name
        ) from exc


def _coerce_positional(params: Sequence[Param], args: Sequence[str]) -> list:
    required = [p for p in params if p.required]
    if len(args) < len(required):
        missing = ", ".join(p.name for p in required[len(args):])
        raise ArgumentError(f"missing required argument(s): {missing}")
    if len(args) > len(params):
        raise ArgumentError(f"too many arguments (expected at most {len(params)})")
    out = []
    for param, raw in zip(params, args):
        out.append(raw if isinstance(raw, param.type) or (param.is_flag and isinstance(raw, bool)) else _coerce_scalar(param, str(raw)))
    return out


def _argparse_type(p: Param) -> Callable:
    prefix = f"{p.name!r}: "

    def convert(raw: str) -> Any:
        try:
            return _coerce_scalar(p, raw)
        except CommandError as exc:
            msg = str(exc)
            # argparse already names the failing argument itself; drop our own prefix.
            raise argparse.ArgumentTypeError(msg[len(prefix):] if msg.startswith(prefix) else msg) from None

    return convert


class _Color:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    CYAN = "\033[36m"
    GREEN = "\033[32m"


def use_color(explicit: Optional[bool] = None) -> bool:
    """Decide whether to colorize CLI help: explicit choice, else NO_COLOR/FORCE_COLOR env vars, else tty detection."""
    if explicit is not None:
        return explicit
    if os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("FORCE_COLOR") is not None:
        return True
    return sys.stdout.isatty()


def _make_formatter_class(color: bool) -> type:
    class _ColorHelpFormatter(argparse.RawDescriptionHelpFormatter):
        def _paint(self, code: str, text: str) -> str:
            return f"{code}{text}{_Color.RESET}" if color and text else text

        def start_section(self, heading):
            return super().start_section(self._paint(_Color.BOLD, heading))

        def _format_usage(self, usage, actions, groups, prefix):
            text = super()._format_usage(usage, actions, groups, prefix)
            if color and prefix:
                text = text.replace(prefix, self._paint(_Color.BOLD, prefix), 1)
            return text

        def _format_action_invocation(self, action):
            text = super()._format_action_invocation(action)
            return self._paint(_Color.GREEN if action.option_strings else _Color.CYAN, text)

    return _ColorHelpFormatter


def _help_text(p: Param, color: bool) -> Optional[str]:
    dim = lambda s: f"{_Color.DIM}{s}{_Color.RESET}" if color else s  # noqa: E731
    if p.required:
        return None
    if p.is_flag:
        return dim(f"(default: {p.default})")
    default = p.default.name if isinstance(p.default, enum.Enum) else repr(p.default)
    return dim(f"(default: {default})")


def _add_argparse_param(sp: argparse.ArgumentParser, p: Param, color: bool = False) -> None:
    metavar = f"{{{','.join(p.choices)}}}" if p.choices else None
    if p.required:
        sp.add_argument(p.name, type=_argparse_type(p), metavar=metavar, help=_help_text(p, color))
    elif p.is_flag:
        sp.add_argument(f"--{p.name}", action="store_true" if not p.default else "store_false",
                         dest=p.name, default=p.default, help=_help_text(p, color))
    else:
        sp.add_argument(f"--{p.name}", type=_argparse_type(p), default=p.default,
                         metavar=metavar, help=_help_text(p, color))


class AutoFire:
    """A registry of commands exposable on a shell surface and/or a CLI surface."""

    def __init__(self) -> None:
        self._by_name: dict = {}
        self._commands: list = []
        self._categories: dict = {}

    def category(self, name: str, *, title: Optional[str] = None, order: int = 0) -> str:
        """Register (or update) metadata for a category, controlling its display title/order."""
        self._categories[name] = Category(name=name, title=title or name, order=order)
        return name

    def command(
        self,
        *names: str,
        category: Optional[str] = None,
        surfaces: Union[str, Iterable[str]] = ALL_SURFACES,
        resource: Optional[Callable] = None,
        result: Optional[Callable] = None,
        **meta: Any,
    ):
        """Register a function as a command.

        names[0] is canonical; the rest are aliases. If omitted entirely, the
        command is registered under the function's own __name__ (the common case
        where the function is already named after the command). Both surfaces get
        the same argument spec, derived from the function signature:
          - a parameter with no default -> required positional
          - a parameter defaulting to a bool -> a boolean flag
          - any other defaulted parameter -> an optional named argument

        surfaces restricts where the command is exposed ("shell", "cli", or both;
        default both).

        resource, if given, is only valid for cli-only commands. Its own signature
        is introspected the same way as a command's (required/flag/optional), and
        those become additional CLI arguments used to build it; it must return a
        context manager, and the yielded value is passed as the function's first
        positional argument (which is therefore excluded from the function's own
        argument spec). result, if given, maps the function's return value to a
        process exit code.
        """
        surface_set = frozenset([surfaces] if isinstance(surfaces, str) else surfaces)
        unknown = surface_set - ALL_SURFACES
        if unknown:
            raise ValueError(f"unknown surface(s): {sorted(unknown)}")

        def decorator(func):
            resolved_names = names or (func.__name__,)
            if resource is not None and "shell" in surface_set:
                raise ValueError(
                    f"command {resolved_names[0]!r}: resource= wiring is cli-only "
                    f"(a shell command runs inside an already-open session)"
                )
            for n in resolved_names:
                if n in self._by_name:
                    raise CommandError(
                        f"command name/alias {n!r} already registered "
                        f"(by {self._by_name[n].func.__qualname__})"
                    )
            summary, detail = _split_doc(inspect.getdoc(func))
            params = _params_from_signature(inspect.signature(func), skip_first=resource is not None)
            resource_params = ()
            if resource is not None:
                resource_params = _params_from_signature(inspect.signature(resource), skip_first=False)
                dupes = {p.name for p in resource_params} & {p.name for p in params}
                if dupes:
                    raise CommandError(
                        f"command {resolved_names[0]!r}: resource and function share "
                        f"argument name(s) {sorted(dupes)}"
                    )
            cmd = Command(
                name=resolved_names[0],
                aliases=tuple(resolved_names[1:]),
                func=func,
                category=category,
                surfaces=surface_set,
                summary=summary,
                detail=detail,
                params=params,
                resource=resource,
                resource_params=resource_params,
                result=result,
                meta=meta,
            )
            for n in resolved_names:
                self._by_name[n] = cmd
            self._commands.append(cmd)
            return func

        return decorator

    def expose(self, instance: Any) -> None:
        """Bind and register every @autofire.method-marked method found on instance.

        Equivalent to calling fire.command(*names, ...)(getattr(instance, attr))
        for each marked method, in the order they were decorated, using
        getattr(type(instance), attr) so subclass overrides win the same way
        normal attribute lookup would. Raises the same CommandError command()
        raises on a name/alias collision.

        A marked method with no category of its own falls back to
        type(instance)._autofire_category, if set (directly, or via @section(...)
        on the class) — lets a whole class of related commands share one category
        without repeating it on every method.
        """
        default_category = getattr(type(instance), "_autofire_category", None)
        marked = []
        for attr_name in dir(type(instance)):
            func = inspect.getattr_static(type(instance), attr_name, None)
            spec = getattr(func, "_autofire_method", None)
            if spec is not None:
                marked.append((attr_name, spec))
        marked.sort(key=lambda item: item[1].order)
        for attr_name, spec in marked:
            bound = getattr(instance, attr_name)
            names = spec.names or (attr_name,)
            self.command(
                *names,
                category=spec.category if spec.category is not None else default_category,
                surfaces=spec.surfaces,
                resource=spec.resource,
                result=spec.result,
                **spec.meta,
            )(bound)

    def commands(self, *, surface: Optional[str] = None, category: Optional[str] = None) -> Iterator[Command]:
        """Iterate registered commands, optionally filtered by surface and/or category.

        Intended both for rendering grouped help (group the results by .category)
        and for test suites walking the full registry.
        """
        for cmd in self._commands:
            if surface is not None and surface not in cmd.surfaces:
                continue
            if category is not None and cmd.category != category:
                continue
            yield cmd

    def categories(self) -> list:
        """Registered categories, sorted by (order, title)."""
        return sorted(self._categories.values(), key=lambda c: (c.order, c.title))

    def dispatch(self, name: str, *args: str) -> Any:
        """Resolve name/alias and call it positionally with string args (shlex-style).

        Raises UnknownCommandError, SurfaceError, or ArgumentError (all
        CommandError subclasses) depending on what went wrong, so a consumer
        can handle each case distinctly instead of parsing the message text.
        """
        cmd = self._by_name.get(name)
        if cmd is None:
            raise UnknownCommandError(name)
        if "shell" not in cmd.surfaces:
            raise SurfaceError(name, "shell")
        return cmd.func(*_coerce_positional(cmd.params, args))

    def dispatch_line(self, line: str) -> Any:
        """shlex-split line and dispatch it. Raises UnknownCommandError("") on a blank line."""
        parts = hostos.split_command_line(line)
        if not parts:
            raise UnknownCommandError("")
        return self.dispatch(parts[0], *parts[1:])

    def build_argparser(self, prog: Optional[str] = None, color: Optional[bool] = None) -> argparse.ArgumentParser:
        """Build the CLI-surface parser. color=None auto-detects (tty, NO_COLOR/FORCE_COLOR env vars)."""
        color = use_color(color)
        formatter_class = _make_formatter_class(color)
        parser = argparse.ArgumentParser(prog=prog, formatter_class=formatter_class)
        sub = parser.add_subparsers(dest="_autofire_name")
        for cmd in self.commands(surface="cli"):
            sp = sub.add_parser(cmd.name, aliases=list(cmd.aliases), help=cmd.summary,
                                 description=cmd.detail or cmd.summary,
                                 formatter_class=formatter_class)
            for p in cmd.resource_params + cmd.params:
                _add_argparse_param(sp, p, color)
            sp.set_defaults(_autofire_command=cmd)
        return parser

    def run_cli(self, argv: Sequence[str], prog: Optional[str] = None, color: Optional[bool] = None) -> int:
        """Parse argv, run the matched command (opening its resource if any), return an exit code."""
        parser = self.build_argparser(prog=prog, color=color)
        ns = parser.parse_args(argv)
        cmd = getattr(ns, "_autofire_command", None)
        if cmd is None:
            parser.print_help()
            return 2
        func_kwargs = {p.name: getattr(ns, p.name) for p in cmd.params}
        if cmd.resource is not None:
            resource_kwargs = {p.name: getattr(ns, p.name) for p in cmd.resource_params}
            with cmd.resource(**resource_kwargs) as res:
                rv = cmd.func(res, **func_kwargs)
        else:
            rv = cmd.func(**func_kwargs)
        if cmd.result is not None:
            return cmd.result(rv)
        return 0 if rv is None else rv

    def self_check(self) -> None:
        """Smoke-test the registry: every name/alias resolves, every CLI subparser builds.

        Meant to be called from the consuming project's own test suite, e.g.:

            def test_autofire_registry():
                fire.self_check()

        so that adding a new @fire.command(...) is exercised automatically without
        writing a bespoke test for it.
        """
        errors = []
        for cmd in self._commands:
            for n in cmd.names:
                if self._by_name.get(n) is not cmd:
                    errors.append(f"dispatch table inconsistent for {n!r}")
            if cmd.category is not None and cmd.category not in self._categories:
                errors.append(f"command {cmd.name!r} uses unregistered category {cmd.category!r}")
        try:
            self.build_argparser()
        except Exception as exc:  # noqa: BLE001 - surfaced to the caller as a single failure
            errors.append(f"argparse build failed: {exc}")
        if errors:
            raise CommandError("; ".join(errors))


def method(
    *names: str,
    category: Optional[str] = None,
    surfaces: Union[str, Iterable[str]] = ALL_SURFACES,
    resource: Optional[Callable] = None,
    result: Optional[Callable] = None,
    **meta: Any,
):
    """Mark a method for later registration via some AutoFire instance's expose(instance).

    Free-standing (no AutoFire instance needed at class-definition time): same
    name/category/surfaces/resource/result contract as AutoFire.command(), but
    deferred, since there's no instance to bind self to yet. This only stashes
    the metadata on the function; expose(instance) does the actual binding and
    registration (self is never part of the derived argument spec, since binding
    happens on an instance method) against whichever AutoFire it's called on.

    A member left with category=None picks up its class's default category, if
    any was set via a class-level _autofire_category attribute or @section(...)
    (see expose()).
    """
    surface_set = frozenset([surfaces] if isinstance(surfaces, str) else surfaces)
    unknown = surface_set - ALL_SURFACES
    if unknown:
        raise ValueError(f"unknown surface(s): {sorted(unknown)}")

    def decorator(func):
        if hasattr(func, "_autofire_method"):
            raise CommandError(f"{func.__qualname__} is already marked with @autofire.method")
        func._autofire_method = _MethodSpec(
            names=names,
            category=category,
            surfaces=surface_set,
            resource=resource,
            result=result,
            meta=meta,
            order=next(_method_order),
        )
        return func

    return decorator


def section(category: str):
    """Class decorator: set the default category for this class's @method-marked
    members that don't specify their own category.

    Equivalent to setting `_autofire_category = category` directly on the class.
    """

    def decorator(cls):
        cls._autofire_category = category
        return cls

    return decorator
