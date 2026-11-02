"""Record the output of an example the build machine cannot run (a real TPM, ...).

    python site_tools/record.py tpm-demo

Reads site_tools/recorded/tpm-demo.cl (the same block syntax as a ```cl-example fence, plus ``@tpm`` and
``@elide HEAD TAIL`` to keep only the first and last output lines), runs it for
real on THIS machine, and writes site_tools/recorded/tpm-demo.json, which a ``@recorded tpm-demo`` block then shows.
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

if __name__ == "__main__":
    name = sys.argv[1]
    source = (HERE / "recorded" / f"{name}.cl").read_text()
    elide = re.search(r"(?m)^@elide (\d+) (\d+)$", source)          # keep only the first A and last B output lines
    block = cl_hooks.Block(re.sub(r"(?m)^@elide .*\n", "", source))
    shown = cl_hooks._run_page(f"record-{name}", [block])[0]
    if elide:
        head, tail = int(elide.group(1)), int(elide.group(2))
        for step in shown:
            lines = step["out"].split("\n")
            if len(lines) > head + tail:
                step["out"] = "\n".join([*lines[:head], "...", *lines[-tail:]])
    (HERE / "recorded" / f"{name}.json").write_text(json.dumps(shown, indent=1, ensure_ascii=False))
    print(f"recorded {len(shown)} step(s) -> recorded/{name}.json")
