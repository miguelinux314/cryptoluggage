"""Record the output of an example the build machine cannot run (a real TPM, ...).

    python site_tools/record.py tpm-demo

Reads site_tools/recorded/tpm-demo.cl (the same block syntax as a ```cl-example fence, plus ``@tpm``), runs it for
real on THIS machine, and writes site_tools/recorded/tpm-demo.json, which a ``@recorded tpm-demo`` block then shows.
Commit both files. The recording is a snapshot: re-run it when the CLI output changes.
"""
import json
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import cl_hooks  # noqa: E402

if __name__ == "__main__":
    name = sys.argv[1]
    block = cl_hooks.Block((HERE / "recorded" / f"{name}.cl").read_text())
    shown = cl_hooks._run_page(f"record-{name}", [block])[0]
    (HERE / "recorded" / f"{name}.json").write_text(json.dumps(shown, indent=1, ensure_ascii=False))
    print(f"recorded {len(shown)} step(s) -> recorded/{name}.json")
