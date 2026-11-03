"""Record the output of an example the build machine cannot run (a real TPM, ...).

    python doc/manual/tools/record.py tpm-demo

Reads doc/manual/tools/recorded/tpm-demo.cl (the same block syntax as a ```cl-example fence, plus ``@tpm`` and
``@elide HEAD TAIL`` to keep only the first and last output lines, ``@cut START | END [=> MARKER]`` to replace the
output from the line matching START up to the one matching END by MARKER (default ...); ``--retrim`` re-applies them to the saved recording), runs it for
real on THIS machine, and writes doc/manual/tools/recorded/tpm-demo.json, which a ``@recorded tpm-demo`` block then shows.
Commit both files. The recording is a snapshot: re-run it when the CLI output changes.
"""
import json
import re
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import cl_hooks  # noqa: E402

def _plain(line: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", line)


def _cut(text: str, start: re.Pattern, end: re.Pattern, marker: str = "...") -> str:
    """Replace the output from the line matching start up to (not including) the one matching end by marker."""
    kept, skipping = [], False
    for line in text.split("\n"):
        if not skipping and start.search(_plain(line)):
            skipping = True
            if marker != "-":                              # "-" = drop silently, no marker line
                kept.append(marker)
        if skipping and end.search(_plain(line)):
            skipping = False
        if not skipping:
            kept.append(line)
    return "\n".join(kept)


def _unwrap(text: str, cols: int = 96) -> str:    # 96 = the recording terminal's width (clrun.run)
    """The terminal hard-wraps at cols, which can split a word (`prom` / `pt_toolkit`). Join a line that is exactly
    cols wide with the next one, then re-wrap the joined text at word boundaries."""
    import textwrap
    out, buffer = [], ""
    for line in text.split("\n"):
        buffer += line
        if len(_plain(line)) == cols and "\x1b" not in line:
            continue
        out.extend(textwrap.wrap(buffer, width=cols, break_long_words=False, break_on_hyphens=False) or [""]
                   if len(buffer) > cols else [buffer])
        buffer = ""
    if buffer:
        out.append(buffer)
    # no blank line right before a "[... ...]" marker
    out = [l for i, l in enumerate(out) if not (l == "" and i + 1 < len(out) and out[i + 1].startswith("[..."))]
    return "\n".join(out)


if __name__ == "__main__":
    name = sys.argv[1]
    source = (HERE / "recorded" / f"{name}.cl").read_text()
    elide = re.search(r"(?m)^@elide (\d+) (\d+)$", source)          # keep only the first A and last B output lines
    cuts = re.findall(r"(?m)^@cut (.+?) \| (.+?)(?: => (.+))?$", source)  # replace output from line A up to (not incl.) B by a marker
    drops = re.findall(r"(?m)^@drop (.+)$", source)                  # drop single lines matching a regex
    block = cl_hooks.Block(re.sub(r"(?m)^@(elide|cut|drop) .*\n", "", source))
    out_file = HERE / "recorded" / f"{name}.json"
    if "--retrim" in sys.argv:                                       # re-apply the trimming to the saved recording
        shown = json.loads(out_file.read_text())
    else:
        shown = cl_hooks._run_page(f"record-{name}", [block])[0]
    for step in shown:
        for pattern in drops:
            step["out"] = "\n".join(l for l in step["out"].split("\n") if not re.search(pattern, _plain(l)))
        for start, end, marker in cuts:
            step["out"] = _cut(step["out"], re.compile(start), re.compile(end), marker or "...")
        if elide:
            head, tail = int(elide.group(1)), int(elide.group(2))
            lines = step["out"].split("\n")
            if len(lines) > head + tail:
                step["out"] = "\n".join([*lines[:head], "...", *lines[-tail:]])
        step["out"] = _unwrap(re.sub(r"\n{3,}", "\n\n", step["out"]).strip("\n"))
    out_file.write_text(json.dumps(shown, indent=1, ensure_ascii=False))
    print(f"recorded {len(shown)} step(s) -> recorded/{name}.json")
