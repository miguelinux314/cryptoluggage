#!/bin/sh
# stdin: a `git archive` tar of the tree to build. Writes the sdist and wheel to /out.
# Env: SOURCE_DATE_EPOCH (commit time; makes the build reproducible).
set -eu
mkdir /tmp/src /tmp/out
tar -x -C /tmp/src
cd /tmp/src

python -m build --outdir /tmp/out >/tmp/build.log 2>&1 || { cat /tmp/build.log; exit 1; }
twine check /tmp/out/*

echo "--- wheel contents (top level) ---"
python - <<'PY'
import glob, sys, zipfile
wheel = glob.glob("/tmp/out/*.whl")[0]
names = zipfile.ZipFile(wheel).namelist()
tops = sorted({n.split("/")[0] for n in names})
print(" ".join(tops))
bad = [t for t in tops if t != "cryptoluggage" and not t.endswith(".dist-info")]
if bad:
    sys.exit(f"unexpected top-level entries in the wheel: {bad}")
PY
echo "--- sdist contents (top level of the package dir) ---"
python - <<'PY'
import glob, tarfile
sdist = glob.glob("/tmp/out/*.tar.gz")[0]
tops = sorted({n.split("/")[1] for n in tarfile.open(sdist).getnames() if n.count("/") >= 1})
print(" ".join(tops))
PY

echo "--- smoke test: fresh venv, install the wheel, run cl ---"
python -m venv /tmp/venv
/tmp/venv/bin/pip install --quiet /tmp/out/*.whl
# (`info` does not exist before 4.0.0: older releases are only checked for starting at all)
/tmp/venv/bin/cl info --quiet >/dev/null 2>&1 || /tmp/venv/bin/cl --help >/dev/null
/tmp/venv/bin/python -c "import importlib.metadata as m; print('installed', m.version('cryptoluggage'))"

cp /tmp/out/* /out/
ls -l /tmp/out
