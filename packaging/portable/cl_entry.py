"""PyInstaller entry point for the portable `cl` binary.

Not part of the cryptoluggage package itself - this is pure build plumbing. It just calls the
same console-script entry point that `pyproject.toml`'s `[project.scripts] cl =
"cryptoluggage.__main__:__main__"` already wires up for a normal pip install, so the portable
binary's behavior is identical to `python -m cryptoluggage` / the installed `cl` script, not a
separate code path that could drift from it.
"""

from cryptoluggage.__main__ import __main__

if __name__ == "__main__":
    __main__()
